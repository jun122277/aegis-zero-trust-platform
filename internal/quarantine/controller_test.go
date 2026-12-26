package quarantine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jun122277/aegis-zero-trust-platform/internal/policy"
	"github.com/jun122277/aegis-zero-trust-platform/internal/quarantine"
)

func TestControllerEndToEndGuardrails(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	hmacKey := []byte("aegis-falco-webhook-hmac-key-2026-prod")
	roleARN := "arn:aws:iam::111111111111:role/aegis-workload-node-role"

	spoolDir := t.TempDir()
	wormSink, err := quarantine.NewDirectoryWormSink(spoolDir)
	if err != nil {
		t.Fatalf("NewDirectoryWormSink failed: %v", err)
	}

	podStore := quarantine.NewMemoryPodClient(quarantine.PodSnapshot{
		Namespace:         "aegis",
		Name:              "order-api-a",
		UID:               "uid-order-api-a-0001",
		NodeName:          "aegis-worker-1",
		PodIP:             "10.244.0.15",
		Phase:             "Running",
		ServiceAccount:    "default",
		Labels:            map[string]string{"app.kubernetes.io/name": "order-api", policy.LabelTrafficState: "active"},
		ContainerImages:   []string{"localhost:5000/aegis/order-api@sha256:1111111111111111111111111111111111111111111111111111111111111111"},
		ContainerIDs:      []string{"containerd://9a8b7c6d5e4f"},
		TotalRestartCount: 0,
	})

	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:                  hmacKey,
		ExtraProtectedNamespaces: []string{"monitoring"},
		WorkloadRoleARN:          roleARN,
		PodClient:                podStore,
		ForensicSink:             wormSink,
		NowFunc:                  func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewController failed: %v", err)
	}

	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	sendSigned := func(t *testing.T, ts time.Time, key []byte, body string) (*http.Response, []byte) {
		t.Helper()
		tsStr := strconv.FormatInt(ts.Unix(), 10)
		sig, signErr := policy.SignWebhookPayload(key, tsStr, []byte(body))
		if signErr != nil {
			t.Fatalf("SignWebhookPayload failed: %v", signErr)
		}
		req, reqErr := http.NewRequest(http.MethodPost, srv.URL+"/v1/alerts/falco", strings.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest failed: %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(quarantine.HeaderWebhookTimestamp, tsStr)
		req.Header.Set(quarantine.HeaderWebhookSignature, sig)

		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatalf("Do failed: %v", doErr)
		}
		defer func() {
			_ = resp.Body.Close()
		}()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	t.Run("reject forged webhook signature with 401", func(t *testing.T) {
		forgedKey := []byte("attacker-forged-webhook-key-00000000")
		body := `{"rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-a"}}`
		resp, _ := sendSigned(t, fixedNow, forgedKey, body)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		if podStore.PatchCount() != 0 {
			t.Fatalf("PatchCount = %d, want 0 after forged webhook", podStore.PatchCount())
		}
	})

	t.Run("reject replayed webhook outside 5m window with 401", func(t *testing.T) {
		body := `{"rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-a"}}`
		resp, _ := sendSigned(t, fixedNow.Add(-10*time.Minute), hmacKey, body)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	})

	t.Run("block kube-system auto-quarantine to prevent self-inflicted DoS while archiving WORM", func(t *testing.T) {
		body := `{
			"uuid": "f100-kubesystem-dos-attempt",
			"rule": "Access /dev/mem or /dev/kmem",
			"priority": "Critical",
			"output": "Critical /dev/mem read by ops@example.com with AKIAIOSFODNN7EXAMPLE",
			"output_fields": {
				"k8s.ns.name": "kube-system",
				"k8s.pod.name": "coredns-7db6d8ff4d-abcde"
			}
		}`
		resp, raw := sendSigned(t, fixedNow, hmacKey, body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", resp.StatusCode, string(raw))
		}
		var got quarantine.QuarantineResponse
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if got.Action != policy.ActionEscalateOnly {
			t.Fatalf("Action = %q, want %q", got.Action, policy.ActionEscalateOnly)
		}
		if got.RedactedCategories != 2 {
			t.Fatalf("RedactedCategories = %d, want 2 (AWS key + email)", got.RedactedCategories)
		}
		if !got.STSRevokeGenerated {
			t.Fatalf("expected STSRevokeGenerated = true")
		}
		if podStore.PatchCount() != 0 {
			t.Fatalf("PatchCount = %d, want 0 for protected kube-system", podStore.PatchCount())
		}
	})

	t.Run("quarantine compromised workload pod non-destructively and scrub PII before WORM", func(t *testing.T) {
		body := `{
			"uuid": "breach-order-api-001",
			"rule": "Terminal shell in container",
			"priority": "Critical",
			"output": "Shell spawned in order-api-a by attacker@evil.example using Bearer secret_jwt_token_value_12345",
			"output_fields": {
				"k8s.ns.name": "aegis",
				"k8s.pod.name": "order-api-a",
				"container.id": "9a8b7c6d5e4f"
			}
		}`
		resp, raw := sendSigned(t, fixedNow, hmacKey, body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", resp.StatusCode, string(raw))
		}
		var got quarantine.QuarantineResponse
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if got.Action != policy.ActionQuarantine {
			t.Fatalf("Action = %q, want %q", got.Action, policy.ActionQuarantine)
		}
		if got.MitreTechnique != "T1059" {
			t.Fatalf("MitreTechnique = %q, want T1059", got.MitreTechnique)
		}
		if got.PodUID != "uid-order-api-a-0001" {
			t.Fatalf("PodUID = %q, want preserved UID", got.PodUID)
		}

		updatedPod, err := podStore.GetPod(context.Background(), "aegis", "order-api-a")
		if err != nil {
			t.Fatalf("GetPod failed: %v", err)
		}
		if updatedPod.Labels[policy.LabelQuarantine] != policy.QuarantineValueIsolated {
			t.Fatalf("quarantine label = %q, want isolated", updatedPod.Labels[policy.LabelQuarantine])
		}
		if updatedPod.Labels[policy.LabelTrafficState] != policy.TrafficValueDrained {
			t.Fatalf("traffic label = %q, want drained", updatedPod.Labels[policy.LabelTrafficState])
		}
		if updatedPod.Annotations[quarantine.AnnotationWormKey] == "" {
			t.Fatalf("expected forensic WORM key annotation on isolated Pod")
		}
		if updatedPod.TotalRestartCount != 0 || updatedPod.UID != "uid-order-api-a-0001" {
			t.Fatalf("no-kill invariant violated: restarts=%d uid=%s", updatedPod.TotalRestartCount, updatedPod.UID)
		}

		// Verify persisted WORM file contains tokenized placeholders and zero raw credentials.
		wormFile := filepath.Join(spoolDir, "aegis--inc-breach-order-api-001.json")
		persisted, err := os.ReadFile(wormFile)
		if err != nil {
			t.Fatalf("ReadFile(%s) failed: %v", wormFile, err)
		}
		persistedText := string(persisted)
		if strings.Contains(persistedText, "attacker@evil.example") || strings.Contains(persistedText, "secret_jwt_token_value_12345") {
			t.Fatalf("raw PII or Bearer credential leaked into WORM record: %s", persistedText)
		}
		if !strings.Contains(persistedText, "aws:TokenIssueTime") || !strings.Contains(persistedText, "2026-12-27T08:00:00Z") {
			t.Fatalf("expected aws:TokenIssueTime STS revocation policy in WORM record: %s", persistedText)
		}
	})

	t.Run("idempotently skip already-isolated pod on duplicate alert", func(t *testing.T) {
		body := `{
			"uuid": "breach-order-api-002",
			"rule": "Terminal shell in container",
			"priority": "Critical",
			"output_fields": {
				"k8s.ns.name": "aegis",
				"k8s.pod.name": "order-api-a"
			}
		}`
		resp, raw := sendSigned(t, fixedNow, hmacKey, body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		var got quarantine.QuarantineResponse
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if got.Action != policy.ActionSkipAlreadyIsolated {
			t.Fatalf("Action = %q, want %q", got.Action, policy.ActionSkipAlreadyIsolated)
		}
		if podStore.PatchCount() != 1 {
			t.Fatalf("PatchCount = %d, want 1 (no redundant K8s PATCH)", podStore.PatchCount())
		}
	})

	t.Run("expose OpenMetrics counters, heartbeat gauge, and draining readiness state", func(t *testing.T) {
		metricsResp, err := http.Get(srv.URL + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics failed: %v", err)
		}
		defer func() {
			_ = metricsResp.Body.Close()
		}()
		metricsTextBytes, _ := io.ReadAll(metricsResp.Body)
		metricsText := string(metricsTextBytes)

		for _, expected := range []string{
			"aegis_quarantine_controller_heartbeat_timestamp_seconds",
			`aegis_quarantine_controller_alerts_total{action="QUARANTINE",mitre_technique="T1059"} 1`,
			`aegis_quarantine_controller_alerts_total{action="ESCALATE_ONLY",mitre_technique="T1611"} 1`,
			`aegis_quarantine_controller_alerts_total{action="SKIP_ALREADY_ISOLATED",mitre_technique="T1059"} 1`,
			`aegis_quarantine_controller_webhook_rejections_total{reason="invalid_signature"} 1`,
			`aegis_quarantine_controller_webhook_rejections_total{reason="replay_window_skew"} 1`,
			`aegis_quarantine_controller_worm_records_total{status="stored"} 2`,
		} {
			if !strings.Contains(metricsText, expected) {
				t.Errorf("metrics output missing %q:\n%s", expected, metricsText)
			}
		}

		ctrl.SetDraining(true)
		readyResp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatalf("GET /readyz failed: %v", err)
		}
		_ = readyResp.Body.Close()
		if readyResp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("draining /readyz status = %d, want 503", readyResp.StatusCode)
		}
	})
}

func TestKubeRESTPodClientTLSAndProjectedTokenRotation(t *testing.T) {
	var currentBearer atomic.Value
	currentBearer.Store("rotated-sa-jwt-v1")

	var patchReceived bytes.Buffer
	var patchContentType string
	var patchFieldManager string

	kubeAPIMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Bearer " + currentBearer.Load().(string)
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"forbidden"}`))
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/aegis/pods/order-api-a":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"metadata":{"name":"order-api-a","namespace":"aegis","uid":"uid-tls-1","labels":{"security.aegis.io/traffic":"active"}},
				"spec":{"nodeName":"kind-worker","serviceAccountName":"default","containers":[{"image":"localhost:5000/aegis/order-api@sha256:aaaa"}]},
				"status":{"phase":"Running","podIP":"10.244.1.9","containerStatuses":[{"containerID":"containerd://abc","restartCount":0}]}
			}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/aegis/pods/order-api-a":
			patchContentType = r.Header.Get("Content-Type")
			patchFieldManager = r.URL.Query().Get("fieldManager")
			_, _ = io.Copy(&patchReceived, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"metadata":{"name":"order-api-a","namespace":"aegis","uid":"uid-tls-1","labels":{"security.aegis.io/quarantine":"isolated","security.aegis.io/traffic":"drained"}},
				"spec":{"nodeName":"kind-worker","serviceAccountName":"default","containers":[{"image":"localhost:5000/aegis/order-api@sha256:aaaa"}]},
				"status":{"phase":"Running","podIP":"10.244.1.9","containerStatuses":[{"containerID":"containerd://abc","restartCount":0}]}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kubeAPIMock.Close()

	saDir := t.TempDir()
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: kubeAPIMock.Certificate().Raw,
	})
	if err := os.WriteFile(filepath.Join(saDir, "ca.crt"), caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(saDir, "jwt"), []byte("rotated-sa-jwt-v1\n"), 0o600); err != nil {
		t.Fatalf("write jwt failed: %v", err)
	}

	client, err := quarantine.NewInClusterKubePodClient(kubeAPIMock.URL, saDir, "ca.crt", "jwt")
	if err != nil {
		t.Fatalf("NewInClusterKubePodClient failed: %v", err)
	}

	snap, err := client.GetPod(context.Background(), "aegis", "order-api-a")
	if err != nil {
		t.Fatalf("GetPod failed: %v", err)
	}
	if snap.UID != "uid-tls-1" || snap.PodIP != "10.244.1.9" {
		t.Fatalf("unexpected PodSnapshot: %+v", snap)
	}

	// Simulate kubelet hourly projected ServiceAccount JWT rotation on disk without restarting client.
	currentBearer.Store("rotated-sa-jwt-v2")
	if err := os.WriteFile(filepath.Join(saDir, "jwt"), []byte("rotated-sa-jwt-v2\n"), 0o600); err != nil {
		t.Fatalf("rotate jwt failed: %v", err)
	}

	patched, err := client.PatchPodQuarantine(
		context.Background(),
		"aegis",
		"order-api-a",
		map[string]string{policy.LabelQuarantine: policy.QuarantineValueIsolated, policy.LabelTrafficState: policy.TrafficValueDrained},
		map[string]string{policy.AnnotationMitreTechnique: "T1059"},
	)
	if err != nil {
		t.Fatalf("PatchPodQuarantine after token rotation failed: %v", err)
	}
	if patchContentType != "application/merge-patch+json" {
		t.Fatalf("Content-Type = %q, want application/merge-patch+json", patchContentType)
	}
	if patchFieldManager != quarantine.FieldManagerName {
		t.Fatalf("fieldManager = %q, want %q", patchFieldManager, quarantine.FieldManagerName)
	}
	if patched.Labels[policy.LabelQuarantine] != policy.QuarantineValueIsolated {
		t.Fatalf("patched labels = %+v", patched.Labels)
	}
	if !strings.Contains(patchReceived.String(), `"security.aegis.io/quarantine":"isolated"`) {
		t.Fatalf("unexpected merge-patch body: %s", patchReceived.String())
	}

	// Verify strict RFC-1123 path traversal rejection before any HTTP call is made.
	if _, err := client.GetPod(context.Background(), "../kube-system", "coredns"); !errors.Is(err, quarantine.ErrInvalidK8sIdentifier) {
		t.Fatalf("expected ErrInvalidK8sIdentifier for path traversal, got %v", err)
	}
}

func TestS3SigV4WormSinkAndWriteOnceProtection(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 9, 15, 0, 0, time.UTC)
	kmsARN := "arn:aws:kms:us-east-1:222222222222:key/12345678-1234-1234-1234-1234567890ab"

	var gotHeaders http.Header
	var gotPath string
	s3Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		gotHeaders = r.Header.Clone()
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Mock.Close()

	s3Sink, err := quarantine.NewS3SigV4WormSink(quarantine.S3WormConfig{
		EndpointURL:   s3Mock.URL,
		Region:        "us-east-1",
		Bucket:        "aegis-forensic-worm-222222222222",
		KeyPrefix:     "pod-quarantine",
		KMSKeyARN:     kmsARN,
		RetentionDays: 90,
		AccessKeyID:   "ASIAEXAMPLEACCESSKEY",
		SecretKey:     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionCred:   "IQoJb3JpZ2luX2VjEJr//////////wEaCXVzLWVhc3QtMSJHMEUCIQD",
		NowFunc:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewS3SigV4WormSink failed: %v", err)
	}

	rec, err := quarantine.BuildForensicRecord(
		"inc-s3-worm-001",
		fixedNow,
		policy.Decision{Action: policy.ActionQuarantine, MitreTechnique: "T1552.005"},
		"Critical",
		"Contact EC2 Instance Metadata Service From Container",
		"GET http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		quarantine.PodSnapshot{Namespace: "aegis", Name: "order-api-a", UID: "uid-1"},
		"arn:aws:iam::111111111111:role/aegis-workload-node-role",
	)
	if err != nil {
		t.Fatalf("BuildForensicRecord failed: %v", err)
	}

	objKey, err := s3Sink.Preserve(context.Background(), rec)
	if err != nil {
		t.Fatalf("S3SigV4WormSink.Preserve failed: %v", err)
	}
	if objKey != "pod-quarantine/20261227/aegis/inc-s3-worm-001.json" {
		t.Fatalf("objectKey = %q", objKey)
	}
	if gotPath != "/aegis-forensic-worm-222222222222/pod-quarantine/20261227/aegis/inc-s3-worm-001.json" {
		t.Fatalf("PUT path = %q", gotPath)
	}
	if gotHeaders.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" {
		t.Fatalf("Object Lock mode = %q, want COMPLIANCE", gotHeaders.Get("X-Amz-Object-Lock-Mode"))
	}
	if gotHeaders.Get("X-Amz-Server-Side-Encryption") != "aws:kms" || gotHeaders.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id") != kmsARN {
		t.Fatalf("missing KMS encryption headers: %+v", gotHeaders)
	}
	if gotHeaders.Get("X-Amz-Sdk-Checksum-Algorithm") != "SHA256" || gotHeaders.Get("X-Amz-Checksum-Sha256") == "" {
		t.Fatalf("missing SHA256 Object Lock checksum headers: %+v", gotHeaders)
	}
	if !strings.HasPrefix(gotHeaders.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLEACCESSKEY/20261227/us-east-1/s3/aws4_request") {
		t.Fatalf("unexpected SigV4 Authorization header: %q", gotHeaders.Get("Authorization"))
	}

	// Verify DirectoryWormSink enforces write-once O_EXCL semantics (rejects second write of same incident).
	dirSink, err := quarantine.NewDirectoryWormSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirectoryWormSink failed: %v", err)
	}
	if _, err := dirSink.Preserve(context.Background(), rec); err != nil {
		t.Fatalf("first Preserve failed: %v", err)
	}
	if _, err := dirSink.Preserve(context.Background(), rec); !errors.Is(err, quarantine.ErrWormObjectOverwrite) {
		t.Fatalf("expected ErrWormObjectOverwrite on duplicate write, got %v", err)
	}
}

func TestConcurrentAlertsRaceSafety(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	hmacKey := []byte("aegis-concurrent-race-test-hmac-key-2026")
	podStore := quarantine.NewMemoryPodClient(quarantine.PodSnapshot{
		Namespace: "aegis",
		Name:      "worker-target",
		UID:       "uid-race-1",
		Phase:     "Running",
		Labels:    map[string]string{policy.LabelTrafficState: "active"},
	})
	wormSink, err := quarantine.NewDirectoryWormSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirectoryWormSink failed: %v", err)
	}

	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:      hmacKey,
		PodClient:    podStore,
		ForensicSink: wormSink,
		NowFunc:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewController failed: %v", err)
	}

	handler := ctrl.Handler()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body := `{"rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"worker-target"}}`
			tsStr := strconv.FormatInt(fixedNow.Unix(), 10)
			sig, _ := policy.SignWebhookPayload(hmacKey, tsStr, []byte(body))
			req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
			req.Header.Set(quarantine.HeaderWebhookTimestamp, tsStr)
			req.Header.Set(quarantine.HeaderWebhookSignature, sig)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("worker %d got HTTP %d", idx, rec.Code)
			}
			_ = ctrl.Metrics().Render()
		}(i)
	}
	wg.Wait()
}
