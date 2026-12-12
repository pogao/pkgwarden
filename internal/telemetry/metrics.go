// Package telemetry exports pkgwarden's Prometheus metrics and ties log
// lines to the inbound request that caused them through a request ID.
//
// Metrics are process-wide, so the collectors live in one package-level
// registry instead of being threaded through every adapter. The recording
// functions take plain strings so that this package imports nothing else
// from pkgwarden but the ecosystem list.
package telemetry

import (
	"cmp"
	"net/http"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var registry = prometheus.NewRegistry()

// version overrides the module version in build_info. Builds without VCS
// information, such as the container image, set it with
// -ldflags "-X github.com/pogao/pkgwarden/internal/telemetry.version=v1.2.3".
var version string

var (
	metric = promauto.With(registry)

	// Artifact downloads stream whole files, so latency buckets reach a minute.
	latencyBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}

	httpRequests = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "http_requests_total",
		Help: "Inbound requests processed, by ecosystem, method and status code.",
	}, []string{"ecosystem", "method", "code"})
	httpDuration = metric.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "pkgwarden", Name: "http_request_duration_seconds",
		Help: "Inbound request latency, by ecosystem.", Buckets: latencyBuckets,
	}, []string{"ecosystem"})
	_ = metric.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "http_requests_in_flight",
		Help: "Inbound requests in progress, not counting /healthz and /metrics.",
	}, func() float64 { return float64(inFlight.Load()) })
	httpRefused = metric.NewCounter(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "http_requests_refused_total",
		Help: "Inbound requests answered with 503 because -max-in-flight requests were in progress.",
	})
	decisions = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "decisions_total",
		Help: "Policy decisions applied, by ecosystem, stage (metadata or artifact) and decision (allow, warn or block).",
	}, []string{"ecosystem", "stage", "decision"})
	findings = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "findings_total",
		Help: "Rules behind warn and block decisions, each rule counted once per decision.",
	}, []string{"ecosystem", "stage", "rule", "decision"})
	artifactsServed = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "artifacts_served_total",
		Help: "Package files relayed to clients, by ecosystem.",
	}, []string{"ecosystem"})
	artifactBytes = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "artifact_bytes_total",
		Help: "Bytes of package files relayed to clients, by ecosystem.",
	}, []string{"ecosystem"})
	upstreamRequests = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "upstream_requests_total",
		Help: `Outbound requests, by host and status code ("error" when no response arrived).`,
	}, []string{"host", "code"})
	upstreamDuration = metric.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "pkgwarden", Name: "upstream_request_duration_seconds",
		Help: "Outbound latency until the response headers arrive, by host.", Buckets: latencyBuckets,
	}, []string{"host"})
	upstreamInFlight = metric.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "upstream_requests_in_flight",
		Help: "Outbound requests in progress, by host, from the start of the round trip until it fails or the response body is read to the end, fails, or is closed.",
	}, []string{"host"})
	cacheRequests = metric.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "cache_requests_total",
		Help: "Cache lookups, by cache (metadata or advisory) and result (hit or miss).",
	}, []string{"cache", "result"})
	advisorySources = metric.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "advisory_source_enabled",
		Help: "1 for each advisory source this instance queries, 0 for each it does not.",
	}, []string{"source"})
	openSSFLastSuccess = metric.NewGauge(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "openssf_last_success_timestamp_seconds",
		Help: "Unix time of the last successful OpenSSF dataset load; 0 until the first.",
	})
	openSSFPackages = metric.NewGauge(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "openssf_packages",
		Help: "Packages in the loaded OpenSSF malicious-packages index.",
	})
	openSSFFailures = metric.NewCounter(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "openssf_refresh_failures_total",
		Help: "Failed OpenSSF dataset refreshes.",
	})
	goIndexNewest = metric.NewGauge(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "go_index_newest_entry_timestamp_seconds",
		Help: "Unix time of the newest Go module index entry read, by the index's clock; 0 until the first sync reaches the head of the feed.",
	})
	goIndexVersions = metric.NewGauge(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "go_index_versions",
		Help: "Module versions held from the Go module index, first seen inside the cooldown window.",
	})
	goIndexFailures = metric.NewCounter(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "go_index_sync_failures_total",
		Help: "Failed Go module index syncs.",
	})
	goIndexFallbacks = metric.NewCounter(prometheus.CounterOpts{
		Namespace: "pkgwarden", Name: "go_index_fallbacks_total",
		Help: "Go loads judged by commit time after the first Go module index sync, because the index was not read past their .info fetches in time.",
	})
	policyInfo = metric.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "policy_info",
		Help: "The policy in effect, as labels on a constant 1.",
	}, []string{"cooldown", "block_severity", "fail_open", "heuristics", "heuristics_warn", "heuristics_block"})
	buildInfo = metric.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pkgwarden", Name: "build_info",
		Help: "The running build, as labels on a constant 1.",
	}, []string{"version", "go_version"})
)

func init() {
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	v := version
	if bi, ok := debug.ReadBuildInfo(); ok && v == "" {
		v = bi.Main.Version
	}
	buildInfo.WithLabelValues(cmp.Or(v, "unknown"), runtime.Version()).Set(1)
}

// Handler serves every metric in the Prometheus exposition format.
func Handler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

var inFlight atomic.Int64

// StartRequest counts a request in progress and reports true, unless limit
// requests already are and limit is above 0. Then it counts a refusal and
// reports false. The caller calls EndRequest when a counted request ends.
func StartRequest(limit int) bool {
	for {
		n := inFlight.Load()
		if limit > 0 && n >= int64(limit) {
			httpRefused.Inc()
			return false
		}
		if inFlight.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// EndRequest counts the end of a request that StartRequest counted.
func EndRequest() { inFlight.Add(-1) }

// RecordDecision counts one policy decision and, once each, the distinct
// rules behind it.
func RecordDecision(ecosystem, stage, decision string, rules []string) {
	decisions.WithLabelValues(ecosystem, stage, decision).Inc()
	for _, r := range rules {
		findings.WithLabelValues(ecosystem, stage, r, decision).Inc()
	}
}

// RecordArtifact counts a package file of n bytes relayed to a client.
func RecordArtifact(ecosystem string, n int64) {
	artifactsServed.WithLabelValues(ecosystem).Inc()
	artifactBytes.WithLabelValues(ecosystem).Add(float64(n))
}

// RecordCache counts a lookup in the named cache.
func RecordCache(cache string, hit bool) {
	result := "miss"
	if hit {
		result = "hit"
	}
	cacheRequests.WithLabelValues(cache, result).Inc()
}

// SetAdvisorySources publishes which advisory sources, by name, are queried.
func SetAdvisorySources(enabled map[string]bool) {
	for source, on := range enabled {
		v := 0.0
		if on {
			v = 1
		}
		advisorySources.WithLabelValues(source).Set(v)
	}
}

// RecordOpenSSFLoad records a successful OpenSSF dataset load.
func RecordOpenSSFLoad(packages int, at time.Time) {
	openSSFPackages.Set(float64(packages))
	openSSFLastSuccess.Set(float64(at.Unix()))
}

// RecordOpenSSFFailure counts a failed OpenSSF dataset refresh.
func RecordOpenSSFFailure() { openSSFFailures.Inc() }

// RecordGoIndexSync records a successful Go module index sync that holds
// versions entries, the newest of them from newest.
func RecordGoIndexSync(versions int, newest time.Time) {
	goIndexVersions.Set(float64(versions))
	goIndexNewest.Set(float64(newest.Unix()))
}

// RecordGoIndexFailure counts a failed Go module index sync.
func RecordGoIndexFailure() { goIndexFailures.Inc() }

// RecordGoIndexFallback counts a Go load judged by commit time because the
// Go module index was behind it.
func RecordGoIndexFallback() { goIndexFallbacks.Inc() }

// Policy describes the policy in effect for the policy_info metric.
type Policy struct {
	Cooldown        time.Duration
	BlockSeverity   string
	FailOpen        bool
	Heuristics      bool
	HeuristicsWarn  int
	HeuristicsBlock int
}

// SetPolicy publishes p as the policy in effect.
func SetPolicy(p Policy) {
	policyInfo.Reset()
	policyInfo.WithLabelValues(p.Cooldown.String(), p.BlockSeverity, strconv.FormatBool(p.FailOpen),
		strconv.FormatBool(p.Heuristics), strconv.Itoa(p.HeuristicsWarn), strconv.Itoa(p.HeuristicsBlock)).Set(1)
}
