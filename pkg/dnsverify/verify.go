// Package dnsverify implements an RFC 3263-flavoured DNS verifier
// for SIP From-domains. It is used by the routing script via the
// verifyFromDomain() primitive to decide whether a request from an
// untrusted source genuinely originates from the SIP infrastructure
// of the domain it claims in its From header.
//
// The hot path (Check) NEVER blocks on DNS. On a cache miss the
// configured OnMiss verdict is returned immediately and a background
// worker is enqueued to populate the cache for next time. Positive
// results are cached with a (configurable) cap on TTL; negative
// results (NXDOMAIN) with a short negative TTL; transient failures
// (SERVFAIL, timeout) with an even shorter TTL so recovery is quick
// when a peer fixes a misconfiguration.
//
// Verdicts:
//
//	Pass    source IP is in the domain's DNS footprint
//	Fail    domain exists in DNS but source IP is not in the footprint,
//	        or domain itself does not resolve (NXDOMAIN)
//	Unknown cache is cold and OnMiss=Unknown; or DNS answered
//	        SERVFAIL / timed out
//
// Resolution chain (RFC 3263 §4.1-§4.3, NAPTR omitted for the MVP):
//
//	1. SRV for _sip._udp.<domain>, _sip._tcp.<domain>, _sips._tcp.<domain>
//	2. A/AAAA for each SRV target
//	3. Fallback: bare A/AAAA for <domain>
//
// The verifier returns the UNION of all discovered addresses so the
// check is simple set membership.
package dnsverify

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Verdict is the outcome of a Check.
type Verdict int

const (
	VerdictUnknown Verdict = iota
	VerdictPass
	VerdictFail
)

func (v Verdict) String() string {
	switch v {
	case VerdictPass:
		return "pass"
	case VerdictFail:
		return "fail"
	}
	return "unknown"
}

// ParseVerdict is the inverse of Verdict.String(). Unknown strings
// map to VerdictUnknown.
func ParseVerdict(s string) Verdict {
	switch strings.ToLower(s) {
	case "pass":
		return VerdictPass
	case "fail":
		return VerdictFail
	}
	return VerdictUnknown
}

// LookupStatus captures how the DNS query for a domain resolved.
type LookupStatus int

const (
	StatusUnknown LookupStatus = iota
	StatusOK                   // got at least one address
	StatusNXDomain             // domain explicitly doesn't exist
	StatusTransient            // SERVFAIL / timeout / network error
)

// Result is what Check returns.
type Result struct {
	Verdict Verdict
	// Cached is true when the verdict came from the cache (i.e. we
	// did not enqueue a background refresh for this call). Scripts
	// / events include it so operators can tell cold vs. warm paths
	// apart in dashboards.
	Cached bool
}

// Config tunes a Verifier.
type Config struct {
	PositiveTTL   time.Duration // cap on how long a Pass entry stays valid
	NegativeTTL   time.Duration // TTL for NXDOMAIN entries
	TransientTTL  time.Duration // TTL for SERVFAIL / timeout entries
	MaxEntries    int           // hard cap on cached domains
	Workers       int           // number of concurrent resolver goroutines
	QueueDepth    int           // bounded refresh queue size
	LookupTimeout time.Duration // per-lookup hard timeout
	OnMiss        Verdict       // verdict returned when the cache is cold
}

// DefaultConfig returns a reasonable, production-safe configuration.
func DefaultConfig() Config {
	return Config{
		PositiveTTL:   5 * time.Minute,
		NegativeTTL:   60 * time.Second,
		TransientTTL:  30 * time.Second,
		MaxEntries:    10_000,
		Workers:       8,
		QueueDepth:    256,
		LookupTimeout: 2 * time.Second,
		OnMiss:        VerdictUnknown,
	}
}

// ResolverFn resolves a domain to a set of IPs plus a status.
// Injected into Verifier so tests can run without hitting real DNS.
type ResolverFn func(ctx context.Context, domain string) ([]net.IP, LookupStatus)

// Verifier is the top-level type. Safe for concurrent use.
type Verifier struct {
	cfg     Config
	resolve ResolverFn

	mu      sync.Mutex
	cache   map[string]*cacheEntry
	pending map[string]bool // domains currently being resolved

	queue chan string
	stop  chan struct{}

	hits         atomic.Uint64
	misses       atomic.Uint64
	negativeHits atomic.Uint64
	lookups      atomic.Uint64
	failed       atomic.Uint64
	dropped      atomic.Uint64
	pendingCount atomic.Int64
}

type cacheEntry struct {
	status    LookupStatus
	ips       []net.IP
	fetchedAt time.Time
	expiresAt time.Time
}

func (e *cacheEntry) expired(now time.Time) bool {
	return !e.expiresAt.IsZero() && now.After(e.expiresAt)
}

func (e *cacheEntry) contains(ip net.IP) bool {
	for _, x := range e.ips {
		if x.Equal(ip) {
			return true
		}
	}
	return false
}

// New returns a Verifier. resolve may be nil, in which case
// DefaultResolve (a stdlib-only RFC 3263-ish chain) is used.
func New(cfg Config, resolve ResolverFn) *Verifier {
	if resolve == nil {
		resolve = DefaultResolve
	}
	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.QueueDepth < 1 {
		cfg.QueueDepth = 16
	}
	v := &Verifier{
		cfg:     cfg,
		resolve: resolve,
		cache:   make(map[string]*cacheEntry),
		pending: make(map[string]bool),
		queue:   make(chan string, cfg.QueueDepth),
		stop:    make(chan struct{}),
	}
	for i := 0; i < cfg.Workers; i++ {
		go v.worker()
	}
	go v.sweeper()
	return v
}

// Stop terminates the worker goroutines. Pending refreshes are
// abandoned.
func (v *Verifier) Stop() {
	select {
	case <-v.stop:
	default:
		close(v.stop)
	}
}

// Check returns a verdict for (domain, sourceIP). Never blocks on
// DNS: on cache miss the configured OnMiss verdict is returned and
// a background refresh is enqueued (if the queue has capacity).
func (v *Verifier) Check(domain string, sourceIP net.IP) Result {
	domain = canonical(domain)
	if domain == "" || sourceIP == nil {
		return Result{Verdict: VerdictUnknown}
	}

	now := time.Now()
	v.mu.Lock()
	entry, ok := v.cache[domain]
	v.mu.Unlock()

	if !ok {
		v.misses.Add(1)
		v.enqueue(domain)
		return Result{Verdict: v.cfg.OnMiss}
	}

	if entry.expired(now) {
		// Stale entry: refresh in background, but still answer from
		// the cache rather than returning Unknown. Stale > blank.
		v.enqueue(domain)
	}

	v.hits.Add(1)
	switch entry.status {
	case StatusNXDomain:
		v.negativeHits.Add(1)
		return Result{Verdict: VerdictFail, Cached: true}
	case StatusTransient:
		return Result{Verdict: v.cfg.OnMiss, Cached: true}
	case StatusOK:
		if entry.contains(sourceIP) {
			return Result{Verdict: VerdictPass, Cached: true}
		}
		return Result{Verdict: VerdictFail, Cached: true}
	}
	return Result{Verdict: VerdictUnknown, Cached: true}
}

// Refresh forces a synchronous lookup of domain, bypassing the
// cache. Useful for tests and for the management API's manual flush.
// Returns after the result has been written back to the cache.
func (v *Verifier) Refresh(domain string) {
	domain = canonical(domain)
	if domain == "" {
		return
	}
	v.doResolve(domain)
}

// Flush removes all cached entries. Used by operators after a peer
// rotates infrastructure.
func (v *Verifier) Flush() {
	v.mu.Lock()
	v.cache = make(map[string]*cacheEntry)
	v.mu.Unlock()
}

func (v *Verifier) enqueue(domain string) {
	v.mu.Lock()
	if v.pending[domain] {
		v.mu.Unlock()
		return
	}
	v.pending[domain] = true
	v.mu.Unlock()

	select {
	case v.queue <- domain:
		v.pendingCount.Add(1)
	default:
		// Queue full — give up on this refresh. Undo the pending
		// flag so the next Check for this domain can try again.
		v.dropped.Add(1)
		v.mu.Lock()
		delete(v.pending, domain)
		v.mu.Unlock()
	}
}

func (v *Verifier) worker() {
	for {
		select {
		case <-v.stop:
			return
		case domain := <-v.queue:
			v.doResolve(domain)
			v.pendingCount.Add(-1)
		}
	}
}

func (v *Verifier) doResolve(domain string) {
	v.lookups.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), v.cfg.LookupTimeout)
	defer cancel()

	ips, status := v.resolve(ctx, domain)

	now := time.Now()
	entry := &cacheEntry{
		status:    status,
		ips:       ips,
		fetchedAt: now,
	}
	switch status {
	case StatusOK:
		entry.expiresAt = now.Add(v.cfg.PositiveTTL)
	case StatusNXDomain:
		entry.expiresAt = now.Add(v.cfg.NegativeTTL)
	default:
		entry.expiresAt = now.Add(v.cfg.TransientTTL)
		v.failed.Add(1)
	}

	v.mu.Lock()
	v.cache[domain] = entry
	delete(v.pending, domain)
	if len(v.cache) > v.cfg.MaxEntries {
		v.evictLocked(now)
	}
	v.mu.Unlock()
}

func (v *Verifier) evictLocked(now time.Time) {
	// Expired first.
	for k, e := range v.cache {
		if e.expired(now) {
			delete(v.cache, k)
			if len(v.cache) <= v.cfg.MaxEntries {
				return
			}
		}
	}
	// Still full: evict arbitrary (map iteration order is random).
	for k := range v.cache {
		delete(v.cache, k)
		if len(v.cache) <= v.cfg.MaxEntries {
			return
		}
	}
}

func (v *Verifier) sweeper() {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-v.stop:
			return
		case now := <-t.C:
			v.mu.Lock()
			for k, e := range v.cache {
				if e.expired(now) {
					delete(v.cache, k)
				}
			}
			v.mu.Unlock()
		}
	}
}

func canonical(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

// Stats is a snapshot of the verifier's counters.
type Stats struct {
	Hits         uint64 `json:"hits"`
	Misses       uint64 `json:"misses"`
	NegativeHits uint64 `json:"negative_hits"`
	Lookups      uint64 `json:"lookups"`
	Failed       uint64 `json:"failed"`
	Dropped      uint64 `json:"dropped"`
	Pending      int64  `json:"pending"`
	CacheSize    int    `json:"cache_size"`
}

// Stats returns a snapshot of the verifier's counters.
func (v *Verifier) Stats() Stats {
	v.mu.Lock()
	size := len(v.cache)
	v.mu.Unlock()
	return Stats{
		Hits:         v.hits.Load(),
		Misses:       v.misses.Load(),
		NegativeHits: v.negativeHits.Load(),
		Lookups:      v.lookups.Load(),
		Failed:       v.failed.Load(),
		Dropped:      v.dropped.Load(),
		Pending:      v.pendingCount.Load(),
		CacheSize:    size,
	}
}

// DefaultResolve is the stdlib-only RFC 3263-ish chain used when
// New is called with a nil ResolverFn. NAPTR is intentionally
// omitted in this MVP — most SIP deployments either publish SRV
// directly or rely on A fallback.
func DefaultResolve(ctx context.Context, domain string) ([]net.IP, LookupStatus) {
	var out []net.IP
	seen := map[string]bool{}
	anyFound := false
	var sawNXDomain, sawTransient bool

	add := func(ip net.IP) {
		k := ip.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, ip)
		}
	}

	for _, svc := range []struct{ service, proto string }{
		{"sip", "udp"}, {"sip", "tcp"}, {"sips", "tcp"},
	} {
		_, srvs, err := net.DefaultResolver.LookupSRV(ctx, svc.service, svc.proto, domain)
		if err != nil {
			if isNXDomain(err) {
				sawNXDomain = true
			} else {
				sawTransient = true
			}
			continue
		}
		anyFound = true
		for _, srv := range srvs {
			target := strings.TrimSuffix(srv.Target, ".")
			if target == "" {
				continue
			}
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, target)
			if err != nil {
				if isNXDomain(err) {
					sawNXDomain = true
				} else {
					sawTransient = true
				}
				continue
			}
			for _, a := range addrs {
				add(a.IP)
			}
		}
	}

	if !anyFound {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
		if err != nil {
			if isNXDomain(err) {
				return nil, StatusNXDomain
			}
			return nil, StatusTransient
		}
		for _, a := range addrs {
			add(a.IP)
		}
	}

	if len(out) == 0 {
		if sawNXDomain {
			return nil, StatusNXDomain
		}
		if sawTransient {
			return nil, StatusTransient
		}
		return nil, StatusNXDomain
	}
	return out, StatusOK
}

func isNXDomain(err error) bool {
	if dnsErr, ok := err.(*net.DNSError); ok {
		return dnsErr.IsNotFound
	}
	return false
}
