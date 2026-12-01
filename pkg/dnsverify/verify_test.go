package dnsverify

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver lets tests feed deterministic answers and count lookups.
type fakeResolver struct {
	calls   atomic.Int64
	results map[string]struct {
		ips    []net.IP
		status LookupStatus
	}
}

func (f *fakeResolver) resolve(_ context.Context, domain string) ([]net.IP, LookupStatus) {
	f.calls.Add(1)
	r, ok := f.results[domain]
	if !ok {
		return nil, StatusNXDomain
	}
	return r.ips, r.status
}

func newFake() *fakeResolver {
	return &fakeResolver{results: map[string]struct {
		ips    []net.IP
		status LookupStatus
	}{}}
}

func (f *fakeResolver) set(domain string, status LookupStatus, ips ...string) {
	parsed := make([]net.IP, len(ips))
	for i, s := range ips {
		parsed[i] = net.ParseIP(s)
	}
	f.results[domain] = struct {
		ips    []net.IP
		status LookupStatus
	}{parsed, status}
}

func newVerifier(t *testing.T, f *fakeResolver, cfg Config) *Verifier {
	t.Helper()
	v := New(cfg, f.resolve)
	t.Cleanup(v.Stop)
	return v
}

// waitFor polls until `cond` returns true or the deadline elapses.
// Cleaner than arbitrary sleeps in cache-population tests.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}

func TestColdCacheReturnsOnMissAndEnqueuesLookup(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10", "203.0.113.11")

	v := newVerifier(t, f, DefaultConfig())
	first := v.Check("acme.com", net.ParseIP("203.0.113.10"))
	if first.Verdict != VerdictUnknown {
		t.Errorf("cold cache verdict: want unknown, got %s", first.Verdict)
	}
	if first.Cached {
		t.Error("cold cache must not report Cached=true")
	}

	waitFor(t, 2*time.Second, func() bool {
		return v.Stats().Lookups >= 1
	})
}

func TestWarmCachePassForMatchingIP(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10", "203.0.113.11")
	v := newVerifier(t, f, DefaultConfig())

	v.Refresh("acme.com") // synchronous populate

	r := v.Check("acme.com", net.ParseIP("203.0.113.10"))
	if r.Verdict != VerdictPass {
		t.Errorf("matching IP: want pass, got %s", r.Verdict)
	}
	if !r.Cached {
		t.Error("Cached must be true after Refresh")
	}
}

func TestWarmCacheFailForNonMatchingIP(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10", "203.0.113.11")
	v := newVerifier(t, f, DefaultConfig())

	v.Refresh("acme.com")

	// The attack scenario: the request claims acme.com but arrives
	// from an open-relay IP that is not in acme.com's DNS.
	r := v.Check("acme.com", net.ParseIP("45.129.14.7"))
	if r.Verdict != VerdictFail {
		t.Errorf("relay scenario: want fail, got %s", r.Verdict)
	}
}

func TestNXDomainCachedAsFail(t *testing.T) {
	f := newFake()
	// no entry set -> fake returns NXDomain
	v := newVerifier(t, f, DefaultConfig())

	v.Refresh("does-not-exist.example")

	r := v.Check("does-not-exist.example", net.ParseIP("1.2.3.4"))
	if r.Verdict != VerdictFail {
		t.Errorf("NXDOMAIN: want fail, got %s", r.Verdict)
	}
	if v.Stats().NegativeHits == 0 {
		t.Error("NegativeHits counter did not increment")
	}
}

func TestTransientCachedAsOnMiss(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusTransient)
	cfg := DefaultConfig()
	cfg.OnMiss = VerdictUnknown
	v := newVerifier(t, f, cfg)

	v.Refresh("acme.com")

	r := v.Check("acme.com", net.ParseIP("203.0.113.10"))
	if r.Verdict != VerdictUnknown {
		t.Errorf("transient: want unknown (= OnMiss), got %s", r.Verdict)
	}
	if !r.Cached {
		t.Error("transient should still be Cached=true")
	}
}

func TestExpiredEntryTriggersBackgroundRefresh(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10")
	cfg := DefaultConfig()
	cfg.PositiveTTL = 50 * time.Millisecond
	v := newVerifier(t, f, cfg)

	v.Refresh("acme.com")
	first := f.calls.Load()
	time.Sleep(80 * time.Millisecond)

	// After TTL expires, a Check should (a) still return the stale
	// pass verdict (stale > unknown) and (b) enqueue a refresh.
	r := v.Check("acme.com", net.ParseIP("203.0.113.10"))
	if r.Verdict != VerdictPass {
		t.Errorf("stale entry should still answer pass, got %s", r.Verdict)
	}

	waitFor(t, 2*time.Second, func() bool {
		return f.calls.Load() > first
	})
}

func TestRelayAttackScenarioEndToEnd(t *testing.T) {
	// This is the scenario the user asked about: the request claims
	// From: *@acme.com but reaches us from an open-relay IP that is
	// not part of acme.com's DNS footprint.
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10")
	v := newVerifier(t, f, DefaultConfig())

	v.Refresh("acme.com")

	// Legitimate carrier peer (in-footprint source) → pass.
	legit := v.Check("acme.com", net.ParseIP("203.0.113.10"))
	if legit.Verdict != VerdictPass {
		t.Errorf("legit: want pass, got %s", legit.Verdict)
	}

	// Attacker via naive open relay → fail (relay IP ∉ footprint).
	spoofed := v.Check("acme.com", net.ParseIP("45.129.14.7"))
	if spoofed.Verdict != VerdictFail {
		t.Errorf("relayed spoof: want fail, got %s", spoofed.Verdict)
	}
}

func TestFlushEmptiesCache(t *testing.T) {
	f := newFake()
	f.set("acme.com", StatusOK, "203.0.113.10")
	v := newVerifier(t, f, DefaultConfig())

	v.Refresh("acme.com")
	if v.Stats().CacheSize != 1 {
		t.Errorf("before flush: cache size want 1, got %d", v.Stats().CacheSize)
	}
	v.Flush()
	if v.Stats().CacheSize != 0 {
		t.Errorf("after flush: cache size want 0, got %d", v.Stats().CacheSize)
	}
}

func TestParseVerdict(t *testing.T) {
	cases := map[string]Verdict{
		"pass":    VerdictPass,
		"PASS":    VerdictPass,
		"fail":    VerdictFail,
		"unknown": VerdictUnknown,
		"":        VerdictUnknown,
		"garbage": VerdictUnknown,
	}
	for in, want := range cases {
		if got := ParseVerdict(in); got != want {
			t.Errorf("ParseVerdict(%q) = %s, want %s", in, got, want)
		}
	}
}
