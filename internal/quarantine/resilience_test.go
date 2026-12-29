package quarantine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

type instrumentedPodClient struct {
	inner      *quarantine.MemoryPodClient
	getCalls   atomic.Int64
	patchCalls atomic.Int64
	onGet      func(namespace string, name string)
}

func (p *instrumentedPodClient) GetPod(ctx context.Context, namespace string, name string) (quarantine.PodSnapshot, error) {
	p.getCalls.Add(1)
	if p.onGet != nil {
		p.onGet(namespace, name)
	}
	return p.inner.GetPod(ctx, namespace, name)
}

func (p *instrumentedPodClient) PatchPodQuarantine(ctx context.Context, namespace string, name string, labels map[string]string, annotations map[string]string) (quarantine.PodSnapshot, error) {
	p.patchCalls.Add(1)
	return p.inner.PatchPodQuarantine(ctx, namespace, name, labels, annotations)
}

type toggleablePrimarySink struct {
	fail     atomic.Bool
	mu       sync.Mutex
	uploaded map[string]quarantine.ForensicRecord
}

func (s *toggleablePrimarySink) Preserve(_ context.Context, record quarantine.ForensicRecord) (string, error) {
	if s.fail.Load() {
		return "", errors.New("simulated cross-account S3 503 SlowDown")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uploaded == nil {
		s.uploaded = make(map[string]quarantine.ForensicRecord)
	}
	key := "s3-worm/20261230/" + record.Pod.Namespace + "/" + record.IncidentID + ".json"
	s.uploaded[key] = record
	return key, nil
}

func TestSingleflightBurstCoalescingAndCooldownSuppression(t *testing.T) {
	var nowUnix atomic.Int64
	baseTime := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	nowUnix.Store(baseTime.Unix())
	nowFn := func() time.Time { return time.Unix(nowUnix.Load(), 0).UTC() }

	hmacKey := []byte("aegis-burst-singleflight-hmac-secret-2026")
	memPods := quarantine.NewMemoryPodClient(
		quarantine.PodSnapshot{Namespace: "aegis", Name: "order-api-burst", UID: "uid-burst-1", Phase: "Running", Labels: map[string]string{policy.LabelTrafficState: "active"}},
		quarantine.PodSnapshot{Namespace: "aegis", Name: "order-api-evict-1", UID: "uid-e1", Phase: "Running"},
		quarantine.PodSnapshot{Namespace: "aegis", Name: "order-api-evict-2", UID: "uid-e2", Phase: "Running"},
	)

	podClient := &instrumentedPodClient{
		inner: memPods,
		onGet: func(_ string, name string) {
			if name == "order-api-burst" {
				time.Sleep(25 * time.Millisecond)
			}
		},
	}
	spoolSink, err := quarantine.NewDirectoryWormSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirectoryWormSink: %v", err)
	}

	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:      hmacKey,
		PodClient:    podClient,
		ForensicSink: spoolSink,
		NowFunc:      nowFn,
		BurstConfig: quarantine.BurstGuardConfig{
			MaxInFlight:        8,
			IsolationCooldown:  60 * time.Second,
			MaxCooldownEntries: 2,
		},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	handler := ctrl.Handler()

	const burstSize = 40
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	var quarantineActions atomic.Int64
	var skipActions atomic.Int64

	for i := 0; i < burstSize; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startBarrier
			body := fmt.Sprintf(`{"uuid":"burst-alert-%03d","rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-burst"}}`, idx)
			ts := strconv.FormatInt(nowFn().Unix(), 10)
			sig, _ := policy.SignWebhookPayload(hmacKey, ts, []byte(body))

			req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
			req.Header.Set(quarantine.HeaderWebhookTimestamp, ts)
			req.Header.Set(quarantine.HeaderWebhookSignature, sig)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Errorf("worker %d status = %d, want 200", idx, rec.Code)
				return
			}
			var parsed quarantine.QuarantineResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
				t.Errorf("unmarshal response: %v", err)
				return
			}
			switch parsed.Action {
			case policy.ActionQuarantine:
				quarantineActions.Add(1)
			case policy.ActionSkipAlreadyIsolated:
				skipActions.Add(1)
			default:
				t.Errorf("unexpected action %q", parsed.Action)
			}
		}(i)
	}
	close(startBarrier)
	wg.Wait()

	if quarantineActions.Load() != 1 || skipActions.Load() != burstSize-1 {
		t.Fatalf("actions: quarantine=%d skip=%d, want 1 and %d", quarantineActions.Load(), skipActions.Load(), burstSize-1)
	}
	if podClient.getCalls.Load() != 1 || podClient.patchCalls.Load() != 1 {
		t.Fatalf("kube-apiserver calls under 40x burst: GET=%d PATCH=%d, want 1 and 1", podClient.getCalls.Load(), podClient.patchCalls.Load())
	}

	// Sequential duplicate alerts within cooldown window must hit memory cache (0 extra GETs).
	for i := 0; i < 5; i++ {
		body := fmt.Sprintf(`{"uuid":"seq-dup-%d","rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-burst"}}`, i)
		ts := strconv.FormatInt(nowFn().Unix(), 10)
		sig, _ := policy.SignWebhookPayload(hmacKey, ts, []byte(body))
		req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
		req.Header.Set(quarantine.HeaderWebhookTimestamp, ts)
		req.Header.Set(quarantine.HeaderWebhookSignature, sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("cooldown hit status = %d", rec.Code)
		}
	}
	if podClient.getCalls.Load() != 1 {
		t.Fatalf("expected 0 extra GETs during cooldown window, got total GETs=%d", podClient.getCalls.Load())
	}

	// Exercise bounded FIFO cache eviction (MaxCooldownEntries=2) and TTL expiry.
	for _, podName := range []string{"order-api-evict-1", "order-api-evict-2"} {
		body := fmt.Sprintf(`{"uuid":"evict-%s","rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":%q}}`, podName, podName)
		ts := strconv.FormatInt(nowFn().Unix(), 10)
		sig, _ := policy.SignWebhookPayload(hmacKey, ts, []byte(body))
		req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
		req.Header.Set(quarantine.HeaderWebhookTimestamp, ts)
		req.Header.Set(quarantine.HeaderWebhookSignature, sig)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	metricsOut := string(ctrl.Metrics().Render())
	if !strings.Contains(metricsOut, `aegis_quarantine_controller_burst_suppressions_total{mode="cooldown_cache"} 5`) {
		t.Fatalf("expected cooldown_cache=5 in metrics:\n%s", metricsOut)
	}
}

func TestConcurrencyBackpressureShedding429(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 8, 30, 0, 0, time.UTC)
	hmacKey := []byte("aegis-backpressure-shedding-hmac-key-2026")
	enteredSlowGet := make(chan struct{})
	releaseSlowGet := make(chan struct{})

	memPods := quarantine.NewMemoryPodClient(
		quarantine.PodSnapshot{Namespace: "aegis", Name: "pod-slow", UID: "uid-slow", Phase: "Running"},
		quarantine.PodSnapshot{Namespace: "aegis", Name: "pod-shed", UID: "uid-shed", Phase: "Running"},
	)
	podClient := &instrumentedPodClient{
		inner: memPods,
		onGet: func(_ string, name string) {
			if name == "pod-slow" {
				close(enteredSlowGet)
				<-releaseSlowGet
			}
		},
	}

	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:   hmacKey,
		PodClient: podClient,
		NowFunc:   func() time.Time { return fixedNow },
		BurstConfig: quarantine.BurstGuardConfig{
			MaxInFlight:    1,
			AcquireTimeout: 15 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	handler := ctrl.Handler()

	sendAlert := func(podName string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"uuid":"bp-%s","rule":"Terminal shell in container","priority":"Critical","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":%q}}`, podName, podName)
		ts := strconv.FormatInt(fixedNow.Unix(), 10)
		sig, _ := policy.SignWebhookPayload(hmacKey, ts, []byte(body))
		req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
		req.Header.Set(quarantine.HeaderWebhookTimestamp, ts)
		req.Header.Set(quarantine.HeaderWebhookSignature, sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	slowDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		slowDone <- sendAlert("pod-slow")
	}()

	<-enteredSlowGet
	shedRec := sendAlert("pod-shed")
	close(releaseSlowGet)
	slowRec := <-slowDone

	if shedRec.Code != http.StatusTooManyRequests || shedRec.Header().Get("Retry-After") != "1" {
		t.Fatalf("expected 429 with Retry-After=1 under saturated semaphore, got code=%d headers=%v", shedRec.Code, shedRec.Header())
	}
	if slowRec.Code != http.StatusOK {
		t.Fatalf("expected leader pod-slow to complete 200 OK, got %d", slowRec.Code)
	}
}

func TestTieredWormOutboxFailoverAndTamperVerifiedReplay(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	hmacKey := []byte("aegis-tiered-worm-outbox-hmac-secret-2026")
	spoolDir := t.TempDir()

	outboxSink, err := quarantine.NewDirectoryWormSink(spoolDir)
	if err != nil {
		t.Fatalf("NewDirectoryWormSink: %v", err)
	}
	primary := &toggleablePrimarySink{}
	primary.fail.Store(true)

	tiered, err := quarantine.NewTieredWormSink(primary, outboxSink, quarantine.WormFailureSpoolOutbox)
	if err != nil {
		t.Fatalf("NewTieredWormSink: %v", err)
	}

	podStore := quarantine.NewMemoryPodClient(quarantine.PodSnapshot{
		Namespace: "aegis",
		Name:      "order-api-outbox",
		UID:       "uid-outbox-1",
		Phase:     "Running",
		Labels:    map[string]string{policy.LabelTrafficState: "active"},
	})
	ctrl, err := quarantine.NewController(quarantine.ControllerConfig{
		HMACKey:         hmacKey,
		WorkloadRoleARN: "arn:aws:iam::111111111111:role/aegis-order-api-role",
		PodClient:       podStore,
		ForensicSink:    tiered,
		NowFunc:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	body := `{"uuid":"s3-outage-001","rule":"Terminal shell in container","priority":"Critical","output":"shell spawned by operator=EMP-998877","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-outbox"}}`
	ts := strconv.FormatInt(fixedNow.Unix(), 10)
	sig, _ := policy.SignWebhookPayload(hmacKey, ts, []byte(body))
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts/falco", strings.NewReader(body))
	req.Header.Set(quarantine.HeaderWebhookTimestamp, ts)
	req.Header.Set(quarantine.HeaderWebhookSignature, sig)
	rec := httptest.NewRecorder()
	ctrl.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK via local WORM outbox failover, got %d (%s)", rec.Code, rec.Body.String())
	}
	isolatedPod, err := podStore.GetPod(context.Background(), "aegis", "order-api-outbox")
	if err != nil || isolatedPod.Labels[policy.LabelQuarantine] != policy.QuarantineValueIsolated {
		t.Fatalf("expected immediate Pod isolation during S3 outage, got %+v", isolatedPod)
	}
	if !strings.HasPrefix(isolatedPod.Annotations[quarantine.AnnotationWormKey], quarantine.SpoolDLQKeyPrefix) {
		t.Fatalf("expected dlq-spool:// annotation, got %q", isolatedPod.Annotations[quarantine.AnnotationWormKey])
	}
	if !strings.Contains(string(ctrl.Metrics().Render()), `aegis_quarantine_controller_worm_records_total{status="spooled_dlq"} 1`) {
		t.Fatalf("expected spooled_dlq metric increment")
	}

	// Plant a tampered forensic JSON file in the spool directory to prove SHA-256 tamper rejection.
	validFile := filepath.Join(spoolDir, "aegis--inc-s3-outage-001.json")
	validBytes, err := os.ReadFile(validFile)
	if err != nil {
		t.Fatalf("ReadFile valid spool: %v", err)
	}
	tamperedBytes := strings.Replace(string(validBytes), "[EMPLOYEE_ID-1]", "FORGED-EVIDENCE", 1)
	tamperedFile := filepath.Join(spoolDir, "aegis--inc-tampered-002.json")
	if err := os.WriteFile(tamperedFile, []byte(tamperedBytes), 0o600); err != nil {
		t.Fatalf("WriteFile tampered spool: %v", err)
	}

	// Recover primary S3 sink and run cryptographic spool replay.
	primary.fail.Store(false)
	report, err := quarantine.AuditAndReplaySpool(context.Background(), spoolDir, primary, true)
	if err != nil {
		t.Fatalf("AuditAndReplaySpool: %v", err)
	}
	if report.VerifiedRecords != 1 || report.ReplayedRecords != 1 || len(report.TamperedFiles) != 1 || !report.HasFailures() {
		t.Fatalf("unexpected ReplayReport: %+v", report)
	}
	if _, statErr := os.Stat(validFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected replayed valid spool file to be cleaned up")
	}
	if _, statErr := os.Stat(tamperedFile); statErr != nil {
		t.Fatalf("expected tampered spool file to remain quarantined on disk for investigation")
	}
}
