// Package netpolicy audits Kubernetes NetworkPolicy, CiliumNetworkPolicy, and
// Service manifests to prevent additive-allow quarantine bypasses, L4-over-L7
// HTTP policy shadowing, and Cloud IMDS egress leaks.
package netpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
)

const (
	// MaxManifestBundleBytes bounds JSON manifest bundle parsing (16 MiB).
	MaxManifestBundleBytes = 16 * 1024 * 1024

	DefaultTargetNamespace = "aegis"
	TrafficValueActive     = "active"
	LabelWorkloadName      = "app.kubernetes.io/name"

	IMDSIPv4CIDR = "169.254.169.254/32"
	IMDSIPv6CIDR = "fd00:ec2::254/128"
)

var (
	ErrEmptyManifestBundle           = errors.New("netpolicy: manifest bundle is empty or malformed")
	ErrManifestBundleTooLarge        = errors.New("netpolicy: manifest bundle exceeds 16 MiB limit")
	ErrMissingDefaultDenyPolicy      = errors.New("netpolicy: namespace lacks a podSelector={} Ingress+Egress default-deny NetworkPolicy")
	ErrServiceSelectorIgnoresDrain   = errors.New("netpolicy: Service selector must require security.aegis.io/traffic=active for no-kill draining")
	ErrAllowPolicyBypassesQuarantine = errors.New("netpolicy: workload allow policy must exclude security.aegis.io/quarantine NotIn [isolated]")
	ErrMissingIMDSEgressDeny         = errors.New("netpolicy: CiliumNetworkPolicy must explicitly egressDeny 169.254.169.254/32 and fd00:ec2::254/128")
	ErrMissingQuarantineHardDeny     = errors.New("netpolicy: CiliumNetworkPolicy must enforce ingressDeny/egressDeny all on security.aegis.io/quarantine=isolated")
	ErrMissingL7HTTPAllowlist        = errors.New("netpolicy: CiliumNetworkPolicy must enforce explicit L7 HTTP method/path rules on workload port")
	ErrWildcardL7Rule                = errors.New("netpolicy: Cilium L7 HTTP rule must not combine wildcard method and wildcard path")
	ErrL4RuleShadowsL7Policy         = errors.New("netpolicy: L4-only ingress allow on an L7-protected workload port shadows Cilium Envoy L7 filtering")
)

// AuditReport summarizes a verified zero-trust Kubernetes and Cilium network policy bundle.
type AuditReport struct {
	Namespace            string   `json:"namespace"`
	EvaluatedResources   int      `json:"evaluated_resources"`
	DefaultDenyPolicy    string   `json:"default_deny_policy"`
	IMDSDenyPolicy       string   `json:"imds_deny_policy"`
	QuarantineDenyPolicy string   `json:"quarantine_deny_policy"`
	L7HTTPPolicies       []string `json:"l7_http_policies"`
	DrainingServices     []string `json:"draining_services"`
}

type manifestEnvelope struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   objectMeta        `json:"metadata"`
	Items      []json.RawMessage `json:"items"`
	Spec       json.RawMessage   `json:"spec"`
}

type objectMeta struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type labelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

type labelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels"`
	MatchExpressions []labelSelectorRequirement `json:"matchExpressions"`
}

type serviceSpec struct {
	Selector map[string]string `json:"selector"`
}

type k8sPort struct {
	Protocol string          `json:"protocol"`
	Port     json.RawMessage `json:"port"`
}

type k8sIngressRule struct {
	Ports []k8sPort `json:"ports"`
}

type k8sNetworkPolicySpec struct {
	PodSelector labelSelector     `json:"podSelector"`
	PolicyTypes []string          `json:"policyTypes"`
	Ingress     []k8sIngressRule  `json:"ingress"`
	Egress      []json.RawMessage `json:"egress"`
}

type ciliumHTTPRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type ciliumL7Rules struct {
	HTTP []ciliumHTTPRule `json:"http"`
}

type ciliumPortProtocol struct {
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
}

type ciliumPortRule struct {
	Ports []ciliumPortProtocol `json:"ports"`
	Rules *ciliumL7Rules       `json:"rules"`
}

type ciliumIngressRule struct {
	ToPorts []ciliumPortRule `json:"toPorts"`
}

type ciliumDenyRule struct {
	FromEntities []string `json:"fromEntities"`
	ToEntities   []string `json:"toEntities"`
	ToCIDR       []string `json:"toCIDR"`
}

type ciliumNetworkPolicySpec struct {
	EndpointSelector labelSelector       `json:"endpointSelector"`
	Ingress          []ciliumIngressRule `json:"ingress"`
	Egress           []json.RawMessage   `json:"egress"`
	IngressDeny      []ciliumDenyRule    `json:"ingressDeny"`
	EgressDeny       []ciliumDenyRule    `json:"egressDeny"`
}

type portTargetKey struct {
	app  string
	port string
}

// AuditManifestBundle parses a Kubernetes List JSON or single resource JSON from r
// and verifies zero-trust default-deny, IMDS blocking, L7 HTTP safety, and no-kill quarantine invariants.
func AuditManifestBundle(r io.Reader, targetNamespace string) (*AuditReport, error) {
	if r == nil {
		return nil, ErrEmptyManifestBundle
	}
	ns := strings.TrimSpace(targetNamespace)
	if ns == "" {
		ns = DefaultTargetNamespace
	}

	raw, err := io.ReadAll(io.LimitReader(r, MaxManifestBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEmptyManifestBundle, err)
	}
	if int64(len(raw)) > MaxManifestBundleBytes {
		return nil, ErrManifestBundleTooLarge
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, ErrEmptyManifestBundle
	}

	items, err := unpackManifestItems(raw)
	if err != nil {
		return nil, err
	}

	report := &AuditReport{
		Namespace: ns,
	}

	l7ProtectedTargets := make(map[portTargetKey]string)
	l4IngressTargets := make(map[portTargetKey]string)

	for _, itemRaw := range items {
		var env manifestEnvelope
		if err := json.Unmarshal(itemRaw, &env); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEmptyManifestBundle, err)
		}
		itemNS := strings.TrimSpace(env.Metadata.Namespace)
		if itemNS == "" {
			itemNS = DefaultTargetNamespace
		}
		if itemNS != ns {
			continue
		}

		report.EvaluatedResources++
		name := strings.TrimSpace(env.Metadata.Name)

		switch env.Kind {
		case "Service":
			var spec serviceSpec
			if err := json.Unmarshal(env.Spec, &spec); err != nil {
				return nil, fmt.Errorf("%w: Service %s: %v", ErrEmptyManifestBundle, name, err)
			}
			if len(spec.Selector) == 0 || spec.Selector[policy.LabelTrafficState] != TrafficValueActive {
				return nil, fmt.Errorf("%w: Service %q", ErrServiceSelectorIgnoresDrain, name)
			}
			report.DrainingServices = append(report.DrainingServices, name)

		case "NetworkPolicy":
			var spec k8sNetworkPolicySpec
			if err := json.Unmarshal(env.Spec, &spec); err != nil {
				return nil, fmt.Errorf("%w: NetworkPolicy %s: %v", ErrEmptyManifestBundle, name, err)
			}
			if isDefaultDenyK8sPolicy(spec) {
				report.DefaultDenyPolicy = name
				continue
			}
			if len(spec.Ingress) > 0 || len(spec.Egress) > 0 {
				if !excludesQuarantinedPods(spec.PodSelector) {
					return nil, fmt.Errorf("%w: NetworkPolicy %q", ErrAllowPolicyBypassesQuarantine, name)
				}
			}
			appName := strings.TrimSpace(spec.PodSelector.MatchLabels[LabelWorkloadName])
			if appName != "" && len(spec.Ingress) > 0 {
				for _, ing := range spec.Ingress {
					if len(ing.Ports) == 0 {
						l4IngressTargets[portTargetKey{app: appName, port: "*"}] = name
					}
					for _, p := range ing.Ports {
						portStr := normalizeRawPort(p.Port)
						if portStr != "" {
							l4IngressTargets[portTargetKey{app: appName, port: portStr}] = name
						}
					}
				}
			}

		case "CiliumNetworkPolicy":
			var spec ciliumNetworkPolicySpec
			if err := json.Unmarshal(env.Spec, &spec); err != nil {
				return nil, fmt.Errorf("%w: CiliumNetworkPolicy %s: %v", ErrEmptyManifestBundle, name, err)
			}
			if isNamespaceWideIMDSDeny(spec) {
				report.IMDSDenyPolicy = name
			}
			if isQuarantineHardDeny(spec) {
				report.QuarantineDenyPolicy = name
			}
			if len(spec.Ingress) > 0 || len(spec.Egress) > 0 {
				if !excludesQuarantinedPods(spec.EndpointSelector) {
					return nil, fmt.Errorf("%w: CiliumNetworkPolicy %q", ErrAllowPolicyBypassesQuarantine, name)
				}
			}

			appName := strings.TrimSpace(spec.EndpointSelector.MatchLabels[LabelWorkloadName])
			for _, ing := range spec.Ingress {
				if len(ing.ToPorts) == 0 && appName != "" {
					l4IngressTargets[portTargetKey{app: appName, port: "*"}] = name
				}
				for _, tp := range ing.ToPorts {
					hasHTTP := tp.Rules != nil && len(tp.Rules.HTTP) > 0
					if hasHTTP {
						if err := validateHTTPRules(tp.Rules.HTTP, name); err != nil {
							return nil, err
						}
						report.L7HTTPPolicies = appendUnique(report.L7HTTPPolicies, name)
					}
					for _, portEntry := range tp.Ports {
						portNum := strings.TrimSpace(portEntry.Port)
						if appName == "" || portNum == "" {
							continue
						}
						key := portTargetKey{app: appName, port: portNum}
						if hasHTTP {
							l7ProtectedTargets[key] = name
						} else {
							l4IngressTargets[key] = name
						}
					}
				}
			}
		}
	}

	if report.DefaultDenyPolicy == "" {
		return nil, ErrMissingDefaultDenyPolicy
	}
	if report.IMDSDenyPolicy == "" {
		return nil, ErrMissingIMDSEgressDeny
	}
	if report.QuarantineDenyPolicy == "" {
		return nil, ErrMissingQuarantineHardDeny
	}
	if len(report.L7HTTPPolicies) == 0 {
		return nil, ErrMissingL7HTTPAllowlist
	}
	if len(report.DrainingServices) == 0 {
		return nil, ErrServiceSelectorIgnoresDrain
	}

	for l7Key, l7Policy := range l7ProtectedTargets {
		if l4Policy, shadowed := l4IngressTargets[l7Key]; shadowed {
			return nil, fmt.Errorf("%w: %q shadows L7 HTTP rules in %q on %s:%s", ErrL4RuleShadowsL7Policy, l4Policy, l7Policy, l7Key.app, l7Key.port)
		}
		if wildcardPolicy, shadowed := l4IngressTargets[portTargetKey{app: l7Key.app, port: "*"}]; shadowed {
			return nil, fmt.Errorf("%w: %q shadows L7 HTTP rules in %q on %s:*", ErrL4RuleShadowsL7Policy, wildcardPolicy, l7Policy, l7Key.app)
		}
	}

	return report, nil
}

func unpackManifestItems(raw []byte) ([]json.RawMessage, error) {
	var top manifestEnvelope
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEmptyManifestBundle, err)
	}
	if strings.HasSuffix(top.Kind, "List") {
		if len(top.Items) == 0 {
			return nil, ErrEmptyManifestBundle
		}
		return top.Items, nil
	}
	if strings.TrimSpace(top.Kind) == "" {
		return nil, ErrEmptyManifestBundle
	}
	return []json.RawMessage{raw}, nil
}

func isEmptySelector(sel labelSelector) bool {
	return len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0
}

func isDefaultDenyK8sPolicy(spec k8sNetworkPolicySpec) bool {
	if !isEmptySelector(spec.PodSelector) || len(spec.Ingress) != 0 || len(spec.Egress) != 0 {
		return false
	}
	hasIngress := false
	hasEgress := false
	for _, pt := range spec.PolicyTypes {
		switch strings.TrimSpace(pt) {
		case "Ingress":
			hasIngress = true
		case "Egress":
			hasEgress = true
		}
	}
	return hasIngress && hasEgress
}

func excludesQuarantinedPods(sel labelSelector) bool {
	for _, expr := range sel.MatchExpressions {
		if strings.TrimSpace(expr.Key) != policy.LabelQuarantine {
			continue
		}
		if strings.TrimSpace(expr.Operator) != "NotIn" {
			continue
		}
		for _, v := range expr.Values {
			if strings.TrimSpace(v) == policy.QuarantineValueIsolated {
				return true
			}
		}
	}
	return false
}

func isNamespaceWideIMDSDeny(spec ciliumNetworkPolicySpec) bool {
	if !isEmptySelector(spec.EndpointSelector) {
		return false
	}
	blocksV4 := false
	blocksV6 := false
	for _, rule := range spec.EgressDeny {
		for _, cidr := range rule.ToCIDR {
			switch strings.TrimSpace(cidr) {
			case IMDSIPv4CIDR:
				blocksV4 = true
			case IMDSIPv6CIDR:
				blocksV6 = true
			}
		}
	}
	return blocksV4 && blocksV6
}

func isQuarantineHardDeny(spec ciliumNetworkPolicySpec) bool {
	if len(spec.EndpointSelector.MatchExpressions) != 0 || len(spec.EndpointSelector.MatchLabels) != 1 {
		return false
	}
	if spec.EndpointSelector.MatchLabels[policy.LabelQuarantine] != policy.QuarantineValueIsolated {
		return false
	}
	deniesAllIngress := false
	for _, rule := range spec.IngressDeny {
		if containsEntityAll(rule.FromEntities) {
			deniesAllIngress = true
		}
	}
	deniesAllEgress := false
	for _, rule := range spec.EgressDeny {
		if containsEntityAll(rule.ToEntities) {
			deniesAllEgress = true
		}
	}
	return deniesAllIngress && deniesAllEgress
}

func containsEntityAll(entities []string) bool {
	for _, e := range entities {
		if strings.TrimSpace(e) == "all" {
			return true
		}
	}
	return false
}

func validateHTTPRules(rules []ciliumHTTPRule, policyName string) error {
	for _, r := range rules {
		method := strings.TrimSpace(r.Method)
		path := strings.TrimSpace(r.Path)
		if method == "" || path == "" {
			return fmt.Errorf("%w: %q contains empty method or path", ErrWildcardL7Rule, policyName)
		}
		isWildcardMethod := method == "*" || method == ".*"
		isWildcardPath := path == "*" || path == ".*" || path == "^.*$"
		if isWildcardMethod && isWildcardPath {
			return fmt.Errorf("%w: %q permits unrestricted HTTP method and path", ErrWildcardL7Rule, policyName)
		}
	}
	return nil
}

func normalizeRawPort(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var num int
	if err := json.Unmarshal(raw, &num); err == nil {
		return strconv.Itoa(num)
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return strings.TrimSpace(str)
	}
	return ""
}

func appendUnique(items []string, candidate string) []string {
	for _, item := range items {
		if item == candidate {
			return items
		}
	}
	return append(items, candidate)
}
