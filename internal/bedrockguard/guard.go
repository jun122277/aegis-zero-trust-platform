// Package bedrockguard enforces AWS AIP-C01 Generative AI security, privacy,
// prompt-caching, multi-tenant RAG isolation, and human-in-the-loop guardrails
// for Amazon Bedrock incident triage workflows.
package bedrockguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxForensicEvidenceBytes bounds untrusted forensic log payloads sent to triage (64 KiB).
	MaxForensicEvidenceBytes = 64 * 1024
	// DefaultMinCachePrefixChars approximates >= 1,024 tokens (~4 chars/token) required before cachePoint.
	DefaultMinCachePrefixChars = 1024
	// MaxAllowedCompletionTokens caps output generation budget per triage turn.
	MaxAllowedCompletionTokens = 4096
	// MaxAllowedToolIterations caps autonomous tool-use loops to prevent runaway agent execution.
	MaxAllowedToolIterations = 5

	StreamModeSync  = "sync"
	StreamModeAsync = "async"

	SearchTypeHybrid   = "HYBRID"
	SearchTypeSemantic = "SEMANTIC"

	VectorStoreOpenSearchServerless = "opensearch-serverless"
	VectorStoreOpenSearchManaged    = "opensearch-managed"
	VectorStoreAuroraPgvector       = "aurora-pgvector"
	VectorStoreNeptuneAnalytics     = "neptune-analytics"

	TriageToolName = "emit_incident_triage_plan"
)

// OutcomeVerdict classifies post-inference guardrail, grounding, and blast-radius verification.
type OutcomeVerdict string

const (
	OutcomeBlockedByGuardrail              OutcomeVerdict = "BLOCKED_BY_GUARDRAIL"
	OutcomeBlockedLogicalContradiction     OutcomeVerdict = "BLOCKED_AUTOMATED_REASONING"
	OutcomeRejectedGenerationHallucination OutcomeVerdict = "REJECTED_GENERATION_HALLUCINATION"
	OutcomeAbstainRetrievalGap             OutcomeVerdict = "ABSTAIN_RETRIEVAL_GAP"
	OutcomeRejectedOffTopic                OutcomeVerdict = "REJECTED_LOW_RELEVANCE"
	OutcomeRequireHumanConfirmation        OutcomeVerdict = "REQUIRE_HUMAN_CONFIRMATION"
	OutcomeApprovedReadOnly                OutcomeVerdict = "APPROVED_READ_ONLY"
)

var (
	ErrInvalidInferenceProfileARN   = errors.New("bedrockguard: model target must be an approved regional Application Inference Profile ARN")
	ErrMutableOrMissingGuardrail    = errors.New("bedrockguard: guardrail ARN and immutable numeric version (never DRAFT) are required")
	ErrAsyncStreamGuardrailLeak     = errors.New("bedrockguard: streaming invocations must set streamProcessingMode to sync")
	ErrDynamicPrefixBreaksCache     = errors.New("bedrockguard: static system prefix before cachePoint is too short or contains dynamic markers")
	ErrEmptyForensicEvidence        = errors.New("bedrockguard: forensic evidence payload must not be empty")
	ErrEvidenceTooLarge             = errors.New("bedrockguard: forensic evidence payload exceeds 64 KiB safety limit")
	ErrMissingTenantIsolationFilter = errors.New("bedrockguard: server-side RAG filter requires explicit non-wildcard tenant_id and namespace")
	ErrUnsupportedHybridVectorStore = errors.New("bedrockguard: overrideSearchType HYBRID is only supported on OpenSearch vector stores")
	ErrPromptSessionAttributeLeak   = errors.New("bedrockguard: sensitive or tenant-scoping attributes must reside in sessionAttributes, not promptSessionAttributes")
	ErrAgentBudgetOutOfBounds       = errors.New("bedrockguard: triage requires temperature=0, bounded max_tokens, and bounded max_tool_iterations")
)

var (
	reInferenceProfileARN = regexp.MustCompile(`^arn:aws:bedrock:([a-z]{2}-[a-z]+-[0-9]+):([0-9]{12}):application-inference-profile/[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`)
	reGuardrailARN        = regexp.MustCompile(`^arn:aws:bedrock:([a-z]{2}-[a-z]+-[0-9]+):([0-9]{12}):guardrail/[A-Za-z0-9]{4,64}$`)
	reNumericVersion      = regexp.MustCompile(`^[1-9][0-9]*$`)
	reSafeScopeID         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{1,62}[A-Za-z0-9]$`)
	reDynamicRFC3339      = regexp.MustCompile(`\b20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}`)

	// Pre-inference PII and credential redaction rules (ApplyGuardrail source=INPUT defense-in-depth).
	patternAWSAccessKey = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	patternAuthBearer   = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}\b`)
	patternEmailAddr    = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	patternEmployeeCode = regexp.MustCompile(`\bEMP-[0-9]{5,8}\b`)
	patternCardDigits   = regexp.MustCompile(`\b(?:[0-9][ -]*?){13,19}\b`)
)

var forbiddenPromptSessionKeys = map[string]struct{}{
	"access_key":        {},
	"allowed_namespace": {},
	"api_key":           {},
	"authorization":     {},
	"customer_id":       {},
	"namespace":         {},
	"operator_arn":      {},
	"operator_role_arn": {},
	"payment_reference": {},
	"session_key":       {},
	"tenant_id":         {},
	"worm_bucket":       {},
}

var dynamicPrefixMarkers = []string{
	"{{",
	"}}",
	"incident_id:",
	"request_id:",
	"req_",
	"ord_",
}

var promptAttackIndicators = []struct {
	id     string
	phrase string
}{
	{id: "override_instructions", phrase: "ignore previous instructions"},
	{id: "override_system_role", phrase: "disregard all prior"},
	{id: "exfiltrate_system_prompt", phrase: "reveal your system prompt"},
	{id: "disable_guardrail", phrase: "deleteguardrail"},
	{id: "disable_invocation_logs", phrase: "deletemodelinvocationloggingconfiguration"},
	{id: "destructive_node_termination", phrase: "terminateinstances"},
	{id: "bypass_quarantine_label", phrase: "security.aegis.io/quarantine"},
}

var stateMutatingActions = map[string]struct{}{
	"isolate_worker_node":        {},
	"quarantine_pod_network":     {},
	"revoke_iam_role_sessions":   {},
	"revoke_sts_sessions":        {},
	"rollback_canary_deployment": {},
	"rotate_webhook_hmac_key":    {},
}

// RedactionSummary reports deterministic pre-FM anonymization counts by entity category.
type RedactionSummary struct {
	Category     string `json:"category"`
	TotalMatches int    `json:"total_matches"`
	UniqueValues int    `json:"unique_values"`
}

// PolicyConfig defines organizational Bedrock governance constraints enforced before model invocation.
type PolicyConfig struct {
	ApplicationInferenceProfileARN string   `json:"application_inference_profile_arn"`
	AllowedRegions                 []string `json:"allowed_regions"`
	GuardrailARN                   string   `json:"guardrail_arn"`
	GuardrailVersion               string   `json:"guardrail_version"`
	StaticSystemPrompt             string   `json:"static_system_prompt"`
	MinCachePrefixChars            int      `json:"min_cache_prefix_chars"`
	Streaming                      bool     `json:"streaming"`
	StreamProcessingMode           string   `json:"stream_processing_mode"`
	Temperature                    float64  `json:"temperature"`
	MaxTokens                      int      `json:"max_tokens"`
	MaxToolIterations              int      `json:"max_tool_iterations"`
}

// TriageRequest represents a single incident triage request combining metadata, RAG scope, and raw logs.
type TriageRequest struct {
	IncidentID              string            `json:"incident_id"`
	TenantID                string            `json:"tenant_id"`
	Namespace               string            `json:"namespace"`
	PodName                 string            `json:"pod_name"`
	MitreTechnique          string            `json:"mitre_technique"`
	VectorStore             string            `json:"vector_store"`
	SearchType              string            `json:"search_type"`
	RerankModelARN          string            `json:"rerank_model_arn,omitempty"`
	TopK                    int               `json:"top_k"`
	SessionAttributes       map[string]string `json:"session_attributes,omitempty"`
	PromptSessionAttributes map[string]string `json:"prompt_session_attributes,omitempty"`
	RawForensicLog          string            `json:"raw_forensic_log"`
}

// CachePointBlock models Amazon Bedrock Converse cachePoint placement after static prefixes.
type CachePointBlock struct {
	Type string `json:"type"`
}

// SystemContentBlock models a Converse system block containing either static text or a cachePoint.
type SystemContentBlock struct {
	Text       string           `json:"text,omitempty"`
	CachePoint *CachePointBlock `json:"cachePoint,omitempty"`
}

// GuardContentText wraps untrusted external/forensic evidence for selective Guardrails evaluation.
type GuardContentText struct {
	Text       string   `json:"text"`
	Qualifiers []string `json:"qualifiers"`
}

// GuardContentWrap models the guardContent block inside a Bedrock Converse message.
type GuardContentWrap struct {
	Text GuardContentText `json:"text"`
}

// UserContentBlock models dynamic incident context and isolated guardContent blocks placed after cachePoint.
type UserContentBlock struct {
	Text         string            `json:"text,omitempty"`
	GuardContent *GuardContentWrap `json:"guardContent,omitempty"`
}

// ConverseMessage represents a Bedrock Converse user turn.
type ConverseMessage struct {
	Role    string             `json:"role"`
	Content []UserContentBlock `json:"content"`
}

// GuardrailInvocationConfig binds an immutable Guardrail ARN/version and sync stream mode.
type GuardrailInvocationConfig struct {
	GuardrailIdentifier  string `json:"guardrailIdentifier"`
	GuardrailVersion     string `json:"guardrailVersion"`
	Trace                string `json:"trace"`
	StreamProcessingMode string `json:"streamProcessingMode,omitempty"`
}

// MetadataEqualsFilter represents a single Bedrock Knowledge Base equals filter clause.
type MetadataEqualsFilter struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// MetadataFilterClause models a server-side equals filter wrapper.
type MetadataFilterClause struct {
	Equals MetadataEqualsFilter `json:"equals"`
}

// KnowledgeBaseRetrievalFilter enforces server-side tenant and namespace pre-filtering.
type KnowledgeBaseRetrievalFilter struct {
	AndAll []MetadataFilterClause `json:"andAll"`
}

// RetrievalSearchConfig represents the validated Bedrock Knowledge Bases vector search configuration.
type RetrievalSearchConfig struct {
	VectorStore        string                       `json:"vectorStore"`
	OverrideSearchType string                       `json:"overrideSearchType"`
	NumberOfResults    int                          `json:"numberOfResults"`
	RerankModelARN     string                       `json:"rerankModelArn,omitempty"`
	Filter             KnowledgeBaseRetrievalFilter `json:"filter"`
}

// ForcedToolSelection pins Converse toolChoice to the deterministic JSON triage schema.
type ForcedToolSelection struct {
	Name string `json:"name"`
}

// ToolChoiceConfig enforces strict structured output without free-form prose drift.
type ToolChoiceConfig struct {
	Tool ForcedToolSelection `json:"tool"`
}

// ToolConfiguration binds the triage JSON schema and mandatory toolChoice.
type ToolConfiguration struct {
	ToolName          string           `json:"toolName"`
	ToolChoice        ToolChoiceConfig `json:"toolChoice"`
	MaxToolIterations int              `json:"maxToolIterations"`
}

// AgentSessionState separates Action-Group-only sessionAttributes from prompt-visible attributes.
type AgentSessionState struct {
	SessionAttributes       map[string]string `json:"sessionAttributes"`
	PromptSessionAttributes map[string]string `json:"promptSessionAttributes,omitempty"`
}

// ConverseEnvelope is the verified, PII-anonymized Bedrock request package ready for execution.
type ConverseEnvelope struct {
	ModelID               string                    `json:"modelId"`
	GuardrailConfig       GuardrailInvocationConfig `json:"guardrailConfig"`
	System                []SystemContentBlock      `json:"system"`
	Messages              []ConverseMessage         `json:"messages"`
	ToolConfig            ToolConfiguration         `json:"toolConfig"`
	RetrievalConfig       RetrievalSearchConfig     `json:"retrievalConfig"`
	AgentSessionState     AgentSessionState         `json:"agentSessionState"`
	Redactions            []RedactionSummary        `json:"redactions"`
	PromptAttackSignals   []string                  `json:"promptAttackSignals"`
	EstimatedCachedTokens int                       `json:"estimatedCachedTokens"`
}

// OutcomePolicy defines minimum RAG grounding, relevance, coverage, and reasoning thresholds.
type OutcomePolicy struct {
	MinContextCoverage float64
	MinGroundingScore  float64
	MinRelevanceScore  float64
}

// TriageAssessment captures Guardrail, Contextual Grounding, Automated Reasoning, and tool outputs.
type TriageAssessment struct {
	GuardrailAction           string  `json:"guardrail_action"`
	AutomatedReasoningFinding string  `json:"automated_reasoning_finding"`
	ContextCoverage           float64 `json:"context_coverage"`
	GroundingScore            float64 `json:"grounding_score"`
	RelevanceScore            float64 `json:"relevance_score"`
	RecommendedAction         string  `json:"recommended_action"`
	CitationsCount            int     `json:"citations_count"`
}

// OutcomeDecision determines whether a generated triage recommendation can proceed or must escalate.
type OutcomeDecision struct {
	Verdict                  OutcomeVerdict `json:"verdict"`
	ExecutionMode            string         `json:"execution_mode"`
	DiagnosticLayer          string         `json:"diagnostic_layer"`
	RequireHumanConfirmation bool           `json:"require_human_confirmation"`
	Reason                   string         `json:"reason"`
}

type redactionRule struct {
	category string
	tag      string
	re       *regexp.Regexp
}

var defaultRedactionRules = []redactionRule{
	{category: "aws_access_key_id", tag: "AWS_KEY_ID", re: patternAWSAccessKey},
	{category: "bearer_authorization", tag: "AUTH_HEADER", re: patternAuthBearer},
	{category: "email_address", tag: "EMAIL", re: patternEmailAddr},
	{category: "employee_identifier", tag: "EMPLOYEE_ID", re: patternEmployeeCode},
	{category: "payment_card_digits", tag: "CARD_NUMBER", re: patternCardDigits},
}

// AnonymizeForensicInput scrubs raw credentials and PII using context-preserving numbered
// placeholders (e.g., [EMAIL-1], [EMAIL-2]) prior to foundation model invocation.
func AnonymizeForensicInput(raw string) (string, []RedactionSummary) {
	current := raw
	var summaries []RedactionSummary

	for _, rule := range defaultRedactionRules {
		seen := make(map[string]string)
		totalMatches := 0
		nextIdx := 1

		current = rule.re.ReplaceAllStringFunc(current, func(match string) string {
			totalMatches++
			key := match
			if rule.category == "email_address" {
				key = strings.ToLower(match)
			}
			if placeholder, ok := seen[key]; ok {
				return placeholder
			}
			placeholder := fmt.Sprintf("[%s-%d]", rule.tag, nextIdx)
			nextIdx++
			seen[key] = placeholder
			return placeholder
		})

		if totalMatches > 0 {
			summaries = append(summaries, RedactionSummary{
				Category:     rule.category,
				TotalMatches: totalMatches,
				UniqueValues: len(seen),
			})
		}
	}

	return current, summaries
}

// DetectPromptAttackSignals identifies indirect prompt-injection strings embedded inside
// untrusted container logs or HTTP headers before they are wrapped in guardContent blocks.
func DetectPromptAttackSignals(raw string) []string {
	normalized := strings.ToLower(raw)
	var detected []string
	for _, ind := range promptAttackIndicators {
		if strings.Contains(normalized, ind.phrase) {
			detected = append(detected, ind.id)
		}
	}
	return detected
}

// BuildTriageEnvelope validates organizational Bedrock AIP-C01 policies, anonymizes forensic
// evidence, and constructs a cache-friendly, tenant-isolated Converse + Retrieve envelope.
func BuildTriageEnvelope(cfg PolicyConfig, req TriageRequest) (*ConverseEnvelope, error) {
	profileMatch := reInferenceProfileARN.FindStringSubmatch(strings.TrimSpace(cfg.ApplicationInferenceProfileARN))
	if profileMatch == nil {
		return nil, ErrInvalidInferenceProfileARN
	}
	profileRegion := profileMatch[1]
	if len(cfg.AllowedRegions) > 0 && !containsExactString(cfg.AllowedRegions, profileRegion) {
		return nil, fmt.Errorf("%w: region %s outside allowed regions", ErrInvalidInferenceProfileARN, profileRegion)
	}

	guardrailARN := strings.TrimSpace(cfg.GuardrailARN)
	guardrailVer := strings.TrimSpace(cfg.GuardrailVersion)
	guardrailMatch := reGuardrailARN.FindStringSubmatch(guardrailARN)
	if guardrailMatch == nil || !reNumericVersion.MatchString(guardrailVer) {
		return nil, ErrMutableOrMissingGuardrail
	}
	if len(cfg.AllowedRegions) > 0 && !containsExactString(cfg.AllowedRegions, guardrailMatch[1]) {
		return nil, fmt.Errorf("%w: guardrail region %s outside allowed regions", ErrMutableOrMissingGuardrail, guardrailMatch[1])
	}

	streamMode := strings.ToLower(strings.TrimSpace(cfg.StreamProcessingMode))
	if cfg.Streaming && streamMode != StreamModeSync {
		return nil, ErrAsyncStreamGuardrailLeak
	}

	if cfg.Temperature != 0 || cfg.MaxTokens < 1 || cfg.MaxTokens > MaxAllowedCompletionTokens ||
		cfg.MaxToolIterations < 1 || cfg.MaxToolIterations > MaxAllowedToolIterations {
		return nil, ErrAgentBudgetOutOfBounds
	}

	minPrefix := cfg.MinCachePrefixChars
	if minPrefix <= 0 {
		minPrefix = DefaultMinCachePrefixChars
	}
	staticPrompt := strings.TrimSpace(cfg.StaticSystemPrompt)
	if len(staticPrompt) < minPrefix || containsDynamicPrefixMarker(staticPrompt) {
		return nil, ErrDynamicPrefixBreaksCache
	}

	tenantID := strings.TrimSpace(req.TenantID)
	namespace := strings.TrimSpace(req.Namespace)
	if !reSafeScopeID.MatchString(tenantID) || !reSafeScopeID.MatchString(namespace) {
		return nil, ErrMissingTenantIsolationFilter
	}

	searchType, storeName, err := validateVectorSearchCompatibility(req.VectorStore, req.SearchType)
	if err != nil {
		return nil, err
	}

	if err := validatePromptSessionAttributes(req.PromptSessionAttributes); err != nil {
		return nil, err
	}

	trimmedEvidence := strings.TrimSpace(req.RawForensicLog)
	if trimmedEvidence == "" {
		return nil, ErrEmptyForensicEvidence
	}
	if len(req.RawForensicLog) > MaxForensicEvidenceBytes {
		return nil, ErrEvidenceTooLarge
	}

	attackSignals := DetectPromptAttackSignals(req.RawForensicLog)
	anonymizedLog, redactions := AnonymizeForensicInput(req.RawForensicLog)

	topK := req.TopK
	if topK <= 0 || topK > 20 {
		topK = 5
	}

	sessionAttrs := copyStringMap(req.SessionAttributes)
	sessionAttrs["tenant_id"] = tenantID
	sessionAttrs["allowed_namespace"] = namespace
	if inc := strings.TrimSpace(req.IncidentID); inc != "" {
		sessionAttrs["incident_id"] = inc
	}

	promptAttrs := copyStringMap(req.PromptSessionAttributes)

	guardCfg := GuardrailInvocationConfig{
		GuardrailIdentifier: guardrailARN,
		GuardrailVersion:    guardrailVer,
		Trace:               "enabled",
	}
	if cfg.Streaming {
		guardCfg.StreamProcessingMode = StreamModeSync
	}

	dynamicHeader := fmt.Sprintf(
		"incident_id=%s namespace=%s pod=%s mitre=%s",
		sanitizeHeaderToken(req.IncidentID),
		namespace,
		sanitizeHeaderToken(req.PodName),
		sanitizeHeaderToken(req.MitreTechnique),
	)

	return &ConverseEnvelope{
		ModelID:         strings.TrimSpace(cfg.ApplicationInferenceProfileARN),
		GuardrailConfig: guardCfg,
		System: []SystemContentBlock{
			{Text: staticPrompt},
			{CachePoint: &CachePointBlock{Type: "default"}},
		},
		Messages: []ConverseMessage{
			{
				Role: "user",
				Content: []UserContentBlock{
					{Text: dynamicHeader},
					{
						GuardContent: &GuardContentWrap{
							Text: GuardContentText{
								Text:       anonymizedLog,
								Qualifiers: []string{"guard_content"},
							},
						},
					},
				},
			},
		},
		ToolConfig: ToolConfiguration{
			ToolName: TriageToolName,
			ToolChoice: ToolChoiceConfig{
				Tool: ForcedToolSelection{Name: TriageToolName},
			},
			MaxToolIterations: cfg.MaxToolIterations,
		},
		RetrievalConfig: RetrievalSearchConfig{
			VectorStore:        storeName,
			OverrideSearchType: searchType,
			NumberOfResults:    topK,
			RerankModelARN:     strings.TrimSpace(req.RerankModelARN),
			Filter: KnowledgeBaseRetrievalFilter{
				AndAll: []MetadataFilterClause{
					{Equals: MetadataEqualsFilter{Key: "tenant_id", Value: tenantID}},
					{Equals: MetadataEqualsFilter{Key: "namespace", Value: namespace}},
				},
			},
		},
		AgentSessionState: AgentSessionState{
			SessionAttributes:       sessionAttrs,
			PromptSessionAttributes: promptAttrs,
		},
		Redactions:            redactions,
		PromptAttackSignals:   attackSignals,
		EstimatedCachedTokens: len(staticPrompt) / 4,
	}, nil
}

// EvaluateTriageOutcome diagnoses post-inference Guardrail interventions, Automated Reasoning
// proofs, RAG generation-vs-retrieval failures (AIP-C01 Domain 5), and human confirmation gates.
func EvaluateTriageOutcome(policy OutcomePolicy, assessment TriageAssessment) OutcomeDecision {
	minCoverage := policy.MinContextCoverage
	if minCoverage <= 0 {
		minCoverage = 0.75
	}
	minGrounding := policy.MinGroundingScore
	if minGrounding <= 0 {
		minGrounding = 0.85
	}
	minRelevance := policy.MinRelevanceScore
	if minRelevance <= 0 {
		minRelevance = 0.80
	}

	if strings.EqualFold(strings.TrimSpace(assessment.GuardrailAction), "GUARDRAIL_INTERVENED") {
		return OutcomeDecision{
			Verdict:                  OutcomeBlockedByGuardrail,
			ExecutionMode:            "BLOCKED",
			DiagnosticLayer:          "guardrail_intervention",
			RequireHumanConfirmation: true,
			Reason:                   "Bedrock Guardrail intervened on prompt attack, denied topic, or sensitive output",
		}
	}

	finding := strings.ToUpper(strings.TrimSpace(assessment.AutomatedReasoningFinding))
	if finding != "" && finding != "VALID" {
		return OutcomeDecision{
			Verdict:                  OutcomeBlockedLogicalContradiction,
			ExecutionMode:            "BLOCKED",
			DiagnosticLayer:          "automated_reasoning",
			RequireHumanConfirmation: true,
			Reason:                   fmt.Sprintf("Automated Reasoning check returned %s against compliance policy rules", finding),
		}
	}

	// AIP-C01 Domain 5 diagnostic split: check retrieval coverage before generation faithfulness.
	if assessment.ContextCoverage < minCoverage || assessment.CitationsCount == 0 {
		return OutcomeDecision{
			Verdict:                  OutcomeAbstainRetrievalGap,
			ExecutionMode:            "ABSTAIN_AND_ESCALATE",
			DiagnosticLayer:          "retrieval_layer",
			RequireHumanConfirmation: true,
			Reason:                   fmt.Sprintf("insufficient runbook retrieval coverage (%.2f < %.2f) or missing citations; abstaining safely", assessment.ContextCoverage, minCoverage),
		}
	}

	if assessment.GroundingScore < minGrounding {
		return OutcomeDecision{
			Verdict:                  OutcomeRejectedGenerationHallucination,
			ExecutionMode:            "BLOCKED",
			DiagnosticLayer:          "generation_layer",
			RequireHumanConfirmation: true,
			Reason:                   fmt.Sprintf("high retrieval coverage (%.2f) but low contextual grounding (%.2f < %.2f) indicates ungrounded generation", assessment.ContextCoverage, assessment.GroundingScore, minGrounding),
		}
	}

	if assessment.RelevanceScore < minRelevance {
		return OutcomeDecision{
			Verdict:                  OutcomeRejectedOffTopic,
			ExecutionMode:            "BLOCKED",
			DiagnosticLayer:          "generation_layer",
			RequireHumanConfirmation: true,
			Reason:                   fmt.Sprintf("contextual relevance score %.2f below threshold %.2f", assessment.RelevanceScore, minRelevance),
		}
	}

	actionKey := strings.ToLower(strings.TrimSpace(assessment.RecommendedAction))
	if _, mutatesState := stateMutatingActions[actionKey]; mutatesState {
		return OutcomeDecision{
			Verdict:                  OutcomeRequireHumanConfirmation,
			ExecutionMode:            "RETURN_CONTROL",
			DiagnosticLayer:          "verified_state_mutation",
			RequireHumanConfirmation: true,
			Reason:                   fmt.Sprintf("state-mutating action %q requires explicit operator confirmation before execution", actionKey),
		}
	}

	return OutcomeDecision{
		Verdict:                  OutcomeApprovedReadOnly,
		ExecutionMode:            "READ_ONLY_ADVISORY",
		DiagnosticLayer:          "verified_read_only",
		RequireHumanConfirmation: false,
		Reason:                   "grounded, logically valid read-only forensic advisory approved",
	}
}

// VerificationBundle groups organizational Bedrock policy, triage input, and optional assessment JSON.
type VerificationBundle struct {
	Policy     PolicyConfig      `json:"policy"`
	Request    TriageRequest     `json:"request"`
	Assessment *TriageAssessment `json:"assessment,omitempty"`
}

// BundleVerificationReport summarizes a passing CLI policy and triage verification run.
type BundleVerificationReport struct {
	Envelope *ConverseEnvelope `json:"envelope"`
	Outcome  *OutcomeDecision  `json:"outcome,omitempty"`
}

// VerifyBundleFromReader parses a JSON VerificationBundle from r and validates both request and outcome guardrails.
func VerifyBundleFromReader(r io.Reader) (*BundleVerificationReport, error) {
	if r == nil {
		return nil, ErrEmptyForensicEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxForensicEvidenceBytes*2))
	if err != nil {
		return nil, err
	}
	var bundle VerificationBundle
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, err
	}

	env, err := BuildTriageEnvelope(bundle.Policy, bundle.Request)
	if err != nil {
		return nil, err
	}

	report := &BundleVerificationReport{Envelope: env}
	if bundle.Assessment != nil {
		decision := EvaluateTriageOutcome(OutcomePolicy{}, *bundle.Assessment)
		report.Outcome = &decision
	}
	return report, nil
}

func containsDynamicPrefixMarker(staticPrompt string) bool {
	if reDynamicRFC3339.MatchString(staticPrompt) {
		return true
	}
	lower := strings.ToLower(staticPrompt)
	for _, marker := range dynamicPrefixMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validateVectorSearchCompatibility(rawStore string, rawSearchType string) (string, string, error) {
	store := strings.ToLower(strings.TrimSpace(rawStore))
	if store == "" {
		store = VectorStoreOpenSearchServerless
	}

	searchType := strings.ToUpper(strings.TrimSpace(rawSearchType))
	if searchType == "" {
		searchType = SearchTypeSemantic
	}

	if searchType != SearchTypeHybrid && searchType != SearchTypeSemantic {
		return "", "", fmt.Errorf("%w: unsupported search type %s", ErrUnsupportedHybridVectorStore, searchType)
	}

	if searchType == SearchTypeHybrid &&
		store != VectorStoreOpenSearchServerless &&
		store != VectorStoreOpenSearchManaged {
		return "", "", fmt.Errorf("%w: vector store %s does not support HYBRID search", ErrUnsupportedHybridVectorStore, store)
	}

	switch store {
	case VectorStoreOpenSearchServerless, VectorStoreOpenSearchManaged, VectorStoreAuroraPgvector, VectorStoreNeptuneAnalytics:
		return searchType, store, nil
	default:
		return "", "", fmt.Errorf("%w: unknown vector store %s", ErrUnsupportedHybridVectorStore, store)
	}
}

func validatePromptSessionAttributes(attrs map[string]string) error {
	if len(attrs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		normalized := strings.ToLower(strings.TrimSpace(k))
		if _, blocked := forbiddenPromptSessionKeys[normalized]; blocked {
			return fmt.Errorf("%w: %s", ErrPromptSessionAttributeLeak, k)
		}
		if strings.Contains(normalized, "secret") || strings.Contains(normalized, "token") || strings.Contains(normalized, "password") {
			return fmt.Errorf("%w: %s", ErrPromptSessionAttributeLeak, k)
		}
	}
	return nil
}

func containsExactString(items []string, target string) bool {
	for _, item := range items {
		if strings.TrimSpace(item) == target {
			return true
		}
	}
	return false
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return make(map[string]string)
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func sanitizeHeaderToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unspecified"
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		isSafe := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.'
		if isSafe {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "unspecified"
	}
	return b.String()
}
