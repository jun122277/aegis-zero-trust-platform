// Package quarantine implements an in-cluster Falco webhook receiver that
// isolates compromised Kubernetes Pods via non-destructive label patching while
// preserving sanitized forensic snapshots to immutable WORM storage.
package quarantine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxKubeResponseBytes bounds Kubernetes API Pod JSON responses (2 MiB).
	MaxKubeResponseBytes = 2 * 1024 * 1024
	// FieldManagerName identifies server-side patch ownership on Pod metadata.
	FieldManagerName = "aegis-quarantine-controller"
)

var (
	ErrInvalidK8sIdentifier = errors.New("quarantine: invalid RFC-1123 Kubernetes namespace or pod name")
	ErrInvalidAPIServerURL  = errors.New("quarantine: Kubernetes API server URL must use https://host:port")
	ErrInvalidRootCAPEM     = errors.New("quarantine: failed to parse Kubernetes Root CA certificate PEM")
	ErrEmptyServiceJWT      = errors.New("quarantine: projected ServiceAccount credential file is empty")
	ErrPodNotFound          = errors.New("quarantine: target Pod not found in namespace")
	ErrKubeRBACForbidden    = errors.New("quarantine: Kubernetes RBAC denied Pod access")
)

var reDNS1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// PodSnapshot captures live Kubernetes Pod metadata and runtime container state
// prior to and immediately after non-destructive quarantine label patching.
type PodSnapshot struct {
	Namespace         string            `json:"namespace"`
	Name              string            `json:"name"`
	UID               string            `json:"uid"`
	NodeName          string            `json:"node_name,omitempty"`
	PodIP             string            `json:"pod_ip,omitempty"`
	Phase             string            `json:"phase,omitempty"`
	ServiceAccount    string            `json:"service_account,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	ContainerImages   []string          `json:"container_images,omitempty"`
	ContainerIDs      []string          `json:"container_ids,omitempty"`
	TotalRestartCount int               `json:"total_restart_count"`
}

// PodClient abstracts Kubernetes Pod inspection and metadata-only label patching.
// By design it exposes no Pod deletion or spec-mutation capability.
type PodClient interface {
	GetPod(ctx context.Context, namespace string, name string) (PodSnapshot, error)
	PatchPodQuarantine(ctx context.Context, namespace string, name string, labels map[string]string, annotations map[string]string) (PodSnapshot, error)
}

// KubeClientConfig configures in-cluster TLS and projected ServiceAccount authentication.
type KubeClientConfig struct {
	APIServerURL  string
	RootCAPEM     []byte
	TLSServerName string
	LoadBearerJWT func() (string, error)
	Timeout       time.Duration
}

// KubeRESTPodClient talks directly to kube-apiserver over TLS using a projected
// ServiceAccount JWT and JSON Merge Patch, keeping external dependencies at zero.
type KubeRESTPodClient struct {
	hostHeader    string
	loadBearerJWT func() (string, error)
	httpClient    *http.Client
}

// NewInClusterKubePodClient builds a KubeRESTPodClient from a mounted projected
// ServiceAccount directory containing a Root CA bundle and rotated JWT file.
func NewInClusterKubePodClient(apiServerURL string, mountDir string, caFile string, jwtFile string) (*KubeRESTPodClient, error) {
	resolvedURL := strings.TrimSpace(apiServerURL)
	tlsServerName := ""
	if resolvedURL == "" {
		host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
		port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
		if host == "" {
			return nil, ErrInvalidAPIServerURL
		}
		if port == "" {
			port = "443"
		}
		resolvedURL = "https://" + net.JoinHostPort(host, port)
		tlsServerName = "kubernetes.default.svc"
	}

	caBytes, err := ReadConfinedFile(mountDir, caFile)
	if err != nil {
		return nil, fmt.Errorf("read Kubernetes CA bundle: %w", err)
	}

	loader := func() (string, error) {
		raw, err := ReadConfinedFile(mountDir, jwtFile)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return "", ErrEmptyServiceJWT
		}
		return trimmed, nil
	}

	if _, err := loader(); err != nil {
		return nil, fmt.Errorf("verify projected ServiceAccount credential: %w", err)
	}

	return NewKubeRESTPodClient(KubeClientConfig{
		APIServerURL:  resolvedURL,
		RootCAPEM:     caBytes,
		TLSServerName: tlsServerName,
		LoadBearerJWT: loader,
		Timeout:       5 * time.Second,
	})
}

// NewKubeRESTPodClient constructs a validated TLS-pinned Kubernetes Pod REST client.
func NewKubeRESTPodClient(cfg KubeClientConfig) (*KubeRESTPodClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.APIServerURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, ErrInvalidAPIServerURL
	}
	if cfg.LoadBearerJWT == nil {
		return nil, ErrEmptyServiceJWT
	}

	host := parsed.Hostname()
	portStr := parsed.Port()
	if portStr == "" {
		portStr = "443"
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, ErrInvalidAPIServerURL
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.RootCAPEM) {
		return nil, ErrInvalidRootCAPEM
	}

	serverName := strings.TrimSpace(cfg.TLSServerName)
	if serverName == "" {
		serverName = host
	}

	dialTarget := net.JoinHostPort(host, strconv.Itoa(portNum))
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: serverName,
		},
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", dialTarget)
		},
	}

	return &KubeRESTPodClient{
		hostHeader:    parsed.Host,
		loadBearerJWT: cfg.LoadBearerJWT,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// ValidateK8sIdentifier enforces strict RFC-1123 DNS label syntax on namespaces and Pod names.
func ValidateK8sIdentifier(value string) error {
	trimmed := strings.TrimSpace(value)
	if !reDNS1123Label.MatchString(trimmed) {
		return fmt.Errorf("%w: %q", ErrInvalidK8sIdentifier, value)
	}
	return nil
}

// ReadConfinedFile reads fileName strictly inside baseDir using os.DirFS confinement.
func ReadConfinedFile(baseDir string, fileName string) ([]byte, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(baseDir))
	cleanName := strings.TrimSpace(fileName)
	if cleanDir == "" || cleanName == "" || !fs.ValidPath(cleanName) || strings.Contains(cleanName, "/") || strings.Contains(cleanName, `\`) {
		return nil, fmt.Errorf("invalid confined file reference %q in %q", fileName, baseDir)
	}
	return fs.ReadFile(os.DirFS(cleanDir), cleanName)
}

// GetPod fetches the current metadata and container runtime status of a Pod.
func (c *KubeRESTPodClient) GetPod(ctx context.Context, namespace string, name string) (PodSnapshot, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return PodSnapshot{}, err
	}
	if err := ValidateK8sIdentifier(name); err != nil {
		return PodSnapshot{}, err
	}

	apiPath := "/api/v1/namespaces/" + url.PathEscape(strings.TrimSpace(namespace)) + "/pods/" + url.PathEscape(strings.TrimSpace(name))
	return c.doPodRequest(ctx, http.MethodGet, apiPath, "", nil, "")
}

// PatchPodQuarantine applies a metadata-only JSON Merge Patch adding quarantine
// and service-drain labels plus forensic audit annotations without restarting the Pod.
func (c *KubeRESTPodClient) PatchPodQuarantine(ctx context.Context, namespace string, name string, labels map[string]string, annotations map[string]string) (PodSnapshot, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return PodSnapshot{}, err
	}
	if err := ValidateK8sIdentifier(name); err != nil {
		return PodSnapshot{}, err
	}

	payload := struct {
		Metadata struct {
			Labels      map[string]string `json:"labels,omitempty"`
			Annotations map[string]string `json:"annotations,omitempty"`
		} `json:"metadata"`
	}{}
	payload.Metadata.Labels = copyStringMap(labels)
	payload.Metadata.Annotations = copyStringMap(annotations)

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return PodSnapshot{}, err
	}

	apiPath := "/api/v1/namespaces/" + url.PathEscape(strings.TrimSpace(namespace)) + "/pods/" + url.PathEscape(strings.TrimSpace(name))
	rawQuery := "fieldManager=" + FieldManagerName
	return c.doPodRequest(ctx, http.MethodPatch, apiPath, rawQuery, bodyBytes, "application/merge-patch+json")
}

func (c *KubeRESTPodClient) doPodRequest(ctx context.Context, method string, apiPath string, rawQuery string, body []byte, contentType string) (PodSnapshot, error) {
	jwtValue, err := c.loadBearerJWT()
	if err != nil {
		return PodSnapshot{}, err
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, "https://127.0.0.1/", bodyReader)
	if err != nil {
		return PodSnapshot{}, err
	}
	req.Host = c.hostHeader
	req.URL.Host = c.hostHeader
	req.URL.Path = apiPath
	req.URL.RawQuery = rawQuery
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+jwtValue)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return PodSnapshot{}, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, MaxKubeResponseBytes))
	if err != nil {
		return PodSnapshot{}, err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return decodeKubePodJSON(rawResp)
	case http.StatusNotFound:
		return PodSnapshot{}, ErrPodNotFound
	case http.StatusForbidden, http.StatusUnauthorized:
		return PodSnapshot{}, fmt.Errorf("%w: HTTP %d", ErrKubeRBACForbidden, resp.StatusCode)
	default:
		return PodSnapshot{}, fmt.Errorf("quarantine: kube-apiserver returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
}

type kubePodWire struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		UID         string            `json:"uid"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		NodeName           string `json:"nodeName"`
		ServiceAccountName string `json:"serviceAccountName"`
		Containers         []struct {
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		PodIP             string `json:"podIP"`
		ContainerStatuses []struct {
			ContainerID  string `json:"containerID"`
			ImageID      string `json:"imageID"`
			RestartCount int    `json:"restartCount"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func decodeKubePodJSON(raw []byte) (PodSnapshot, error) {
	var wire kubePodWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return PodSnapshot{}, fmt.Errorf("decode Pod JSON: %w", err)
	}

	images := make([]string, 0, len(wire.Spec.Containers))
	for _, ctr := range wire.Spec.Containers {
		if strings.TrimSpace(ctr.Image) != "" {
			images = append(images, strings.TrimSpace(ctr.Image))
		}
	}

	containerIDs := make([]string, 0, len(wire.Status.ContainerStatuses))
	totalRestarts := 0
	for _, cs := range wire.Status.ContainerStatuses {
		if strings.TrimSpace(cs.ContainerID) != "" {
			containerIDs = append(containerIDs, strings.TrimSpace(cs.ContainerID))
		}
		totalRestarts += cs.RestartCount
	}

	return PodSnapshot{
		Namespace:         wire.Metadata.Namespace,
		Name:              wire.Metadata.Name,
		UID:               wire.Metadata.UID,
		NodeName:          wire.Spec.NodeName,
		PodIP:             wire.Status.PodIP,
		Phase:             wire.Status.Phase,
		ServiceAccount:    wire.Spec.ServiceAccountName,
		Labels:            copyStringMap(wire.Metadata.Labels),
		Annotations:       copyStringMap(wire.Metadata.Annotations),
		ContainerImages:   images,
		ContainerIDs:      containerIDs,
		TotalRestartCount: totalRestarts,
	}, nil
}

// MemoryPodClient provides a concurrency-safe in-memory PodClient for deterministic testing.
type MemoryPodClient struct {
	mu      sync.RWMutex
	pods    map[string]PodSnapshot
	patches int
}

// NewMemoryPodClient constructs an in-memory Pod store seeded with initial Pods.
func NewMemoryPodClient(initial ...PodSnapshot) *MemoryPodClient {
	store := make(map[string]PodSnapshot, len(initial))
	for _, p := range initial {
		key := p.Namespace + "/" + p.Name
		cp := cloneSnapshot(p)
		store[key] = cp
	}
	return &MemoryPodClient{pods: store}
}

// GetPod returns a copy of the stored PodSnapshot or ErrPodNotFound.
func (m *MemoryPodClient) GetPod(_ context.Context, namespace string, name string) (PodSnapshot, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return PodSnapshot{}, err
	}
	if err := ValidateK8sIdentifier(name); err != nil {
		return PodSnapshot{}, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	snap, ok := m.pods[namespace+"/"+name]
	if !ok {
		return PodSnapshot{}, ErrPodNotFound
	}
	return cloneSnapshot(snap), nil
}

// PatchPodQuarantine merges labels and annotations into the stored PodSnapshot without altering UID or restart count.
func (m *MemoryPodClient) PatchPodQuarantine(_ context.Context, namespace string, name string, labels map[string]string, annotations map[string]string) (PodSnapshot, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return PodSnapshot{}, err
	}
	if err := ValidateK8sIdentifier(name); err != nil {
		return PodSnapshot{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	key := namespace + "/" + name
	snap, ok := m.pods[key]
	if !ok {
		return PodSnapshot{}, ErrPodNotFound
	}
	if snap.Labels == nil {
		snap.Labels = make(map[string]string, len(labels))
	}
	for k, v := range labels {
		snap.Labels[k] = v
	}
	if snap.Annotations == nil {
		snap.Annotations = make(map[string]string, len(annotations))
	}
	for k, v := range annotations {
		snap.Annotations[k] = v
	}
	m.pods[key] = snap
	m.patches++
	return cloneSnapshot(snap), nil
}

// PatchCount reports the total number of quarantine metadata patches applied.
func (m *MemoryPodClient) PatchCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.patches
}

func cloneSnapshot(in PodSnapshot) PodSnapshot {
	out := in
	out.Labels = copyStringMap(in.Labels)
	out.Annotations = copyStringMap(in.Annotations)
	if len(in.ContainerImages) > 0 {
		out.ContainerImages = append([]string(nil), in.ContainerImages...)
	}
	if len(in.ContainerIDs) > 0 {
		out.ContainerIDs = append([]string(nil), in.ContainerIDs...)
	}
	return out
}

func copyStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
