package quarantine

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// DefaultMaxInFlightMutations bounds concurrent kube-apiserver + WORM mutations.
	DefaultMaxInFlightMutations = 32
	// DefaultBurstAcquireTimeout bounds how long a distinct Pod mutation waits for a semaphore slot.
	DefaultBurstAcquireTimeout = 250 * time.Millisecond
	// DefaultIsolationCooldown suppresses redundant kube-apiserver GETs for recently isolated Pods.
	DefaultIsolationCooldown = 60 * time.Second
	// DefaultMaxCooldownEntries caps the in-memory isolation cache to prevent unbounded memory growth.
	DefaultMaxCooldownEntries = 4096
)

// BurstDisposition classifies how BurstGuard handled an inbound runtime alert.
type BurstDisposition string

const (
	BurstExecutedLeader    BurstDisposition = "leader"
	BurstCoalescedInFlight BurstDisposition = "coalesced"
	BurstCooldownHit       BurstDisposition = "cooldown_cache"
	BurstBackpressureShed  BurstDisposition = "backpressure_shed"
)

// ErrBurstBackpressureShed indicates all in-flight mutation slots remained busy past AcquireTimeout.
var ErrBurstBackpressureShed = errors.New("quarantine: alert-storm concurrency backpressure limit exceeded")

// BurstGuardConfig tunes per-Pod singleflight coalescing, post-isolation TTL caching, and backpressure.
type BurstGuardConfig struct {
	MaxInFlight        int
	AcquireTimeout     time.Duration
	IsolationCooldown  time.Duration
	MaxCooldownEntries int
	NowFunc            func() time.Time
}

type burstCallResult struct {
	Response   QuarantineResponse
	StatusCode int
	ErrMessage string
}

type inflightMutation struct {
	done chan struct{}
	res  burstCallResult
}

type isolatedPodEntry struct {
	podUID    string
	wormKey   string
	expiresAt time.Time
}

// BurstGuard protects kube-apiserver and cross-account WORM sinks during Falco alert storms
// via per-Pod singleflight coalescing, bounded post-isolation TTL caching, and semaphore shedding.
type BurstGuard struct {
	sem            chan struct{}
	acquireTimeout time.Duration
	cooldownTTL    time.Duration
	maxEntries     int
	nowFunc        func() time.Time

	mu       sync.Mutex
	inflight map[string]*inflightMutation
	isolated map[string]isolatedPodEntry
	fifoKeys []string
}

// NewBurstGuard constructs a concurrency-safe BurstGuard with bounded memory and in-flight limits.
func NewBurstGuard(cfg BurstGuardConfig) *BurstGuard {
	maxInFlight := cfg.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = DefaultMaxInFlightMutations
	}
	acquireTimeout := cfg.AcquireTimeout
	if acquireTimeout == 0 {
		acquireTimeout = DefaultBurstAcquireTimeout
	}
	cooldown := cfg.IsolationCooldown
	if cooldown == 0 {
		cooldown = DefaultIsolationCooldown
	}
	maxEntries := cfg.MaxCooldownEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCooldownEntries
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}

	return &BurstGuard{
		sem:            make(chan struct{}, maxInFlight),
		acquireTimeout: acquireTimeout,
		cooldownTTL:    cooldown,
		maxEntries:     maxEntries,
		nowFunc:        nowFn,
		inflight:       make(map[string]*inflightMutation),
		isolated:       make(map[string]isolatedPodEntry),
	}
}

// Execute coalesces concurrent alerts for targetKey ("namespace/pod"), short-circuits
// recently isolated Pods within cooldownTTL, and enforces global concurrency backpressure.
func (b *BurstGuard) Execute(ctx context.Context, targetKey string, leaderFn func() burstCallResult) (burstCallResult, BurstDisposition, error) {
	b.mu.Lock()
	if entry, ok := b.lookupIsolatedLocked(targetKey); ok {
		b.mu.Unlock()
		return burstCallResult{
			StatusCode: 200,
			Response: QuarantineResponse{
				PodUID:        entry.podUID,
				WormObjectKey: entry.wormKey,
			},
		}, BurstCooldownHit, nil
	}

	if existing, ok := b.inflight[targetKey]; ok {
		b.mu.Unlock()
		select {
		case <-existing.done:
			return existing.res, BurstCoalescedInFlight, nil
		case <-ctx.Done():
			return burstCallResult{}, BurstCoalescedInFlight, ctx.Err()
		}
	}

	call := &inflightMutation{done: make(chan struct{})}
	b.inflight[targetKey] = call
	b.mu.Unlock()

	if !b.acquireSlot(ctx) {
		shedRes := burstCallResult{
			StatusCode: 429,
			ErrMessage: ErrBurstBackpressureShed.Error(),
		}
		b.finishCall(targetKey, call, shedRes, false)
		return shedRes, BurstBackpressureShed, ErrBurstBackpressureShed
	}
	defer b.releaseSlot()

	res := leaderFn()
	cacheIsolation := res.StatusCode == 200 && (res.Response.PodUID != "" || res.Response.PatchedLabels != nil)
	b.finishCall(targetKey, call, res, cacheIsolation)
	return res, BurstExecutedLeader, nil
}

func (b *BurstGuard) acquireSlot(ctx context.Context) bool {
	select {
	case b.sem <- struct{}{}:
		return true
	default:
	}
	if b.acquireTimeout < 0 {
		return false
	}
	timer := time.NewTimer(b.acquireTimeout)
	defer timer.Stop()

	select {
	case b.sem <- struct{}{}:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (b *BurstGuard) releaseSlot() {
	<-b.sem
}

func (b *BurstGuard) finishCall(targetKey string, call *inflightMutation, res burstCallResult, cacheIsolation bool) {
	b.mu.Lock()
	call.res = res
	if cacheIsolation && b.cooldownTTL > 0 {
		b.recordIsolatedLocked(targetKey, res.Response.PodUID, res.Response.WormObjectKey)
	}
	delete(b.inflight, targetKey)
	close(call.done)
	b.mu.Unlock()
}

func (b *BurstGuard) lookupIsolatedLocked(targetKey string) (isolatedPodEntry, bool) {
	if b.cooldownTTL <= 0 {
		return isolatedPodEntry{}, false
	}
	entry, ok := b.isolated[targetKey]
	if !ok {
		return isolatedPodEntry{}, false
	}
	if !b.nowFunc().Before(entry.expiresAt) {
		delete(b.isolated, targetKey)
		return isolatedPodEntry{}, false
	}
	return entry, true
}

func (b *BurstGuard) recordIsolatedLocked(targetKey string, podUID string, wormKey string) {
	now := b.nowFunc()
	if _, exists := b.isolated[targetKey]; !exists {
		for len(b.isolated) >= b.maxEntries && len(b.fifoKeys) > 0 {
			oldest := b.fifoKeys[0]
			b.fifoKeys = b.fifoKeys[1:]
			delete(b.isolated, oldest)
		}
		b.fifoKeys = append(b.fifoKeys, targetKey)
	}
	b.isolated[targetKey] = isolatedPodEntry{
		podUID:    podUID,
		wormKey:   wormKey,
		expiresAt: now.Add(b.cooldownTTL),
	}
}
