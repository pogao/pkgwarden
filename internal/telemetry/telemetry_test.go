package telemetry_test

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pogao/pkgwarden/internal/connpool"
	"github.com/pogao/pkgwarden/internal/telemetry"
	"github.com/pogao/pkgwarden/internal/telemetry/telemetrytest"
)

var generatedID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestMiddlewareRequestID(t *testing.T) {
	tests := []struct {
		name    string
		inbound string
		keep    bool
	}{
		{"generated when absent", "", false},
		{"inbound kept", "lb-7f3a.trace_ID-01", true},
		{"64 characters kept", strings.Repeat("a", 64), true},
		{"65 characters replaced", strings.Repeat("a", 65), false},
		{"space replaced", "abc def", false},
		{"markup replaced", "<script>", false},
		{"colon replaced", "trace:1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := telemetrytest.CaptureLogs(t)
			var seen string
			h := telemetry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = telemetry.RequestID(r.Context())
			}))
			req := httptest.NewRequest("GET", "/npm/left-pad", nil)
			if tt.inbound != "" {
				req.Header.Set("X-Request-Id", tt.inbound)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			echoed := rec.Header().Get("X-Request-Id")
			if echoed == "" || echoed != seen {
				t.Fatalf("response header %q, handler context %q, want the same non-empty ID", echoed, seen)
			}
			if tt.keep && echoed != tt.inbound {
				t.Errorf("ID %q, want inbound %q kept", echoed, tt.inbound)
			}
			if !tt.keep && !generatedID.MatchString(echoed) {
				t.Errorf("ID %q, want a generated 32-hex-digit ID", echoed)
			}
			lines := logs.Messages(t, "request")
			if len(lines) != 1 || lines[0]["request_id"] != echoed {
				t.Errorf("request log lines %v, want one with request_id %q", lines, echoed)
			}
		})
	}
}

func TestMiddlewareLogsAndCountsRequests(t *testing.T) {
	logs := telemetrytest.CaptureLogs(t)
	h := telemetry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pkgwarden-Decision", "block")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "blocked\n")
	}))
	labels := map[string]string{"ecosystem": "npm", "method": "GET", "code": "403"}
	before := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels)

	req := httptest.NewRequest("GET", "/npm/left-pad/-/left-pad-1.3.0.tgz?secret=1", nil)
	req.Header.Set("User-Agent", "npm/10.9.0")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if d := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels) - before; d != 1 {
		t.Errorf("pkgwarden_http_requests_total%v grew by %v, want 1", labels, d)
	}
	lines := logs.Messages(t, "request")
	if len(lines) != 1 {
		t.Fatalf("got %d request lines, want 1: %s", len(lines), logs.Raw())
	}
	want := map[string]any{
		"level": "INFO", "method": "GET", "path": "/npm/left-pad/-/left-pad-1.3.0.tgz", "status": 403.0,
		"bytes": 8.0, "ecosystem": "npm", "decision": "block", "user_agent": "npm/10.9.0", "remote_addr": "192.0.2.1:1234",
	}
	for k, v := range want {
		if lines[0][k] != v {
			t.Errorf("request line %s = %v, want %v", k, lines[0][k], v)
		}
	}
	if _, ok := lines[0]["duration_ms"].(float64); !ok {
		t.Errorf("request line has no numeric duration_ms: %v", lines[0])
	}
}

func TestMiddlewareLabels(t *testing.T) {
	tests := []struct {
		method, path      string
		ecosystem, mlabel string
		level             string
	}{
		{"GET", "/pypi/simple/requests/", "pypi", "GET", "INFO"},
		{"GET", "/rubygems/info/rack", "rubygems", "GET", "INFO"},
		{"GET", "/go/golang.org/x/text/@v/list", "go", "GET", "INFO"},
		{"GET", "/cargo/index/config.json", "cargo", "GET", "INFO"},
		{"GET", "/api/v1/check", "api", "GET", "INFO"},
		{"GET", "/npmx/left-pad", "other", "GET", "INFO"},
		{"PROPFIND", "/npm/left-pad", "npm", "other", "INFO"},
		{"GET", "/healthz", "other", "GET", "DEBUG"},
		{"GET", "/metrics", "other", "GET", "DEBUG"},
	}
	h := telemetry.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			logs := telemetrytest.CaptureLogs(t)
			labels := map[string]string{"ecosystem": tt.ecosystem, "method": tt.mlabel, "code": "200"}
			before := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels)
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tt.method, tt.path, nil))
			if d := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels) - before; d != 1 {
				t.Errorf("pkgwarden_http_requests_total%v grew by %v, want 1", labels, d)
			}
			lines := logs.Messages(t, "request")
			if len(lines) != 1 || lines[0]["level"] != tt.level {
				t.Errorf("request lines %v, want one at %s", lines, tt.level)
			}
		})
	}
}

func TestMiddlewareCountsAClientThatLeftAs499(t *testing.T) {
	tests := []struct {
		name   string
		serve  func(w http.ResponseWriter, leave func())
		status int
	}{
		{"left before the handler wrote anything", func(_ http.ResponseWriter, leave func()) { leave() }, 499},
		{"left before the handler set a status", func(w http.ResponseWriter, leave func()) {
			leave()
			w.WriteHeader(http.StatusForbidden)
		}, 499},
		{"left before the handler wrote a body", func(w http.ResponseWriter, leave func()) {
			leave()
			io.WriteString(w, "ok\n")
		}, 499},
		{"left after the handler set a status", func(w http.ResponseWriter, leave func()) {
			w.WriteHeader(http.StatusOK)
			leave()
			io.WriteString(w, "ok\n")
		}, 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := telemetrytest.CaptureLogs(t)
			labels := map[string]string{"ecosystem": "npm", "method": "GET", "code": strconv.Itoa(tt.status)}
			before := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels)
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			h := telemetry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tt.serve(w, leave) }))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/npm/left-pad", nil).WithContext(ctx))

			if d := telemetrytest.Value(t, "pkgwarden_http_requests_total", labels) - before; d != 1 {
				t.Errorf("pkgwarden_http_requests_total%v grew by %v, want 1", labels, d)
			}
			if lines := logs.Messages(t, "request"); len(lines) != 1 || lines[0]["status"] != float64(tt.status) {
				t.Errorf("request lines %v, want one with status %d", lines, tt.status)
			}
		})
	}
}

func TestTransportLogsUpstreamWithInboundID(t *testing.T) {
	const token = "ghp_secretvalue"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-Id") != "" {
			t.Errorf("upstream received X-Request-Id %q", r.Header.Get("X-Request-Id"))
		}
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	client := &http.Client{Transport: telemetry.Transport(nil)}
	host := strings.TrimPrefix(upstream.URL, "http://")

	logs := telemetrytest.CaptureLogs(t)
	labels := map[string]string{"host": host, "code": "200"}
	before := telemetrytest.Value(t, "pkgwarden_upstream_requests_total", labels)
	h := telemetry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequestWithContext(r.Context(), "GET", upstream.URL+"/graphql?page=2", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/check", nil))

	if d := telemetrytest.Value(t, "pkgwarden_upstream_requests_total", labels) - before; d != 1 {
		t.Errorf("pkgwarden_upstream_requests_total%v grew by %v, want 1", labels, d)
	}
	if strings.Contains(logs.Raw(), token) {
		t.Errorf("log contains the Authorization token: %s", logs.Raw())
	}
	inbound, up := logs.Messages(t, "request"), logs.Messages(t, "upstream")
	if len(inbound) != 1 || len(up) != 1 {
		t.Fatalf("got %d request and %d upstream lines, want 1 each: %s", len(inbound), len(up), logs.Raw())
	}
	if up[0]["request_id"] == nil || up[0]["request_id"] != inbound[0]["request_id"] {
		t.Errorf("upstream request_id %v, inbound %v, want the same", up[0]["request_id"], inbound[0]["request_id"])
	}
	want := map[string]any{"level": "INFO", "method": "GET", "host": host, "path": "/graphql", "status": 200.0, "content_length": 2.0}
	for k, v := range want {
		if up[0][k] != v {
			t.Errorf("upstream line %s = %v, want %v", k, up[0][k], v)
		}
	}
}

func TestTransportCountsFailures(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	host := strings.TrimPrefix(dead.URL, "http://")
	logs := telemetrytest.CaptureLogs(t)
	labels := map[string]string{"host": host, "code": "error"}
	before := telemetrytest.Value(t, "pkgwarden_upstream_requests_total", labels)

	client := &http.Client{Transport: telemetry.Transport(nil)}
	if _, err := client.Get(dead.URL + "/index"); err == nil {
		t.Fatal("request to a closed server succeeded")
	}

	if d := telemetrytest.Value(t, "pkgwarden_upstream_requests_total", labels) - before; d != 1 {
		t.Errorf("pkgwarden_upstream_requests_total%v grew by %v, want 1", labels, d)
	}
	up := logs.Messages(t, "upstream")
	if len(up) != 1 || up[0]["err"] == nil || up[0]["status"] != nil {
		t.Errorf("upstream lines %v, want one with err and no status", up)
	}
}

func TestTransportCountsARequestItsClientAbandonedAsCanceled(t *testing.T) {
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer upstream.Close()
	defer close(release)
	host := strings.TrimPrefix(upstream.URL, "http://")

	tests := []struct {
		name        string
		upstreamCtx func(context.Context) (context.Context, context.CancelFunc)
		timeout     time.Duration
		leave       bool
		code        string
	}{
		{"client left during the request", context.WithCancel, 0, true, "canceled"},
		{"client left during a request on a derived timeout", func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, time.Minute)
		}, 0, true, "canceled"},
		{"shared fetch timed out after its client left", func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
		}, 0, true, "error"},
		{"pkgwarden canceled the request itself", func(ctx context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			time.AfterFunc(100*time.Millisecond, cancel)
			return ctx, cancel
		}, 0, false, "error"},
		{"upstream client timed out", context.WithCancel, 100 * time.Millisecond, false, "error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			telemetrytest.CaptureLogs(t)
			counts := func() map[string]float64 {
				m := map[string]float64{}
				for _, code := range []string{"canceled", "error"} {
					m[code] = telemetrytest.Value(t, "pkgwarden_upstream_requests_total", map[string]string{"host": host, "code": code})
				}
				return m
			}
			before := counts()
			client := &http.Client{Transport: telemetry.Transport(nil), Timeout: tt.timeout}
			inbound, leave := context.WithCancel(context.Background())
			defer leave()
			go func() {
				<-arrived
				if tt.leave {
					leave()
				}
			}()
			h := telemetry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := tt.upstreamCtx(r.Context())
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "GET", upstream.URL+"/left-pad/-/left-pad-1.3.0.tgz", nil)
				if resp, err := client.Do(req); err == nil {
					resp.Body.Close()
					t.Error("upstream request succeeded, want it to end without a response")
				}
			}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/npm/left-pad/-/left-pad-1.3.0.tgz", nil).WithContext(inbound))

			grew := counts()
			for code := range grew {
				grew[code] -= before[code]
			}
			want := map[string]float64{"canceled": 0, "error": 0}
			want[tt.code] = 1
			if !maps.Equal(grew, want) {
				t.Errorf("pkgwarden_upstream_requests_total by code grew by %v, want %v", grew, want)
			}
		})
	}
}

func TestSetAdvisorySources(t *testing.T) {
	telemetry.SetAdvisorySources(map[string]bool{"osv": true, "ghsa": false, "openssf": true})

	for source, want := range map[string]float64{"osv": 1, "ghsa": 0, "openssf": 1} {
		labels := map[string]string{"source": source}
		if got := telemetrytest.Value(t, "pkgwarden_advisory_source_enabled", labels); got != want {
			t.Errorf("pkgwarden_advisory_source_enabled%v = %v, want %v", labels, got, want)
		}
	}
}

// upstreams are the two ways pkgwarden reaches a registry: HTTP/1 through
// net/http's transport, and HTTP/2 through connpool, as cmd/pkgwarden sets
// it up.
var upstreams = []struct {
	name  string
	proto int
	serve func(t *testing.T, h http.Handler) (*httptest.Server, http.RoundTripper)
}{
	{"HTTP/1", 1, func(t *testing.T, h http.Handler) (*httptest.Server, http.RoundTripper) {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return s, telemetry.Transport(nil)
	}},
	{"HTTP/2", 2, func(t *testing.T, h http.Handler) (*httptest.Server, http.RoundTripper) {
		s := httptest.NewUnstartedServer(h)
		s.EnableHTTP2 = true
		s.StartTLS()
		t.Cleanup(s.Close)
		return s, telemetry.Transport(connpool.New(&http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   s.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
		}))
	}},
}

func upstreamInFlight(t *testing.T, s *httptest.Server) float64 {
	t.Helper()
	return telemetrytest.Value(t, "pkgwarden_upstream_requests_in_flight", map[string]string{"host": s.Listener.Addr().String()})
}

func openUpstream(t *testing.T, ctx context.Context, rt http.RoundTripper, method string, s *httptest.Server, proto int) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, s.URL+"/left-pad/-/left-pad-1.3.0.tgz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		t.Fatalf("%s upstream: %v", method, err)
	}
	if resp.ProtoMajor != proto {
		resp.Body.Close()
		t.Fatalf("response over HTTP/%d, want HTTP/%d", resp.ProtoMajor, proto)
	}
	return resp
}

// sendHeadersThenWait sends the response headers and the start of a body
// that does not end until the request does.
func sendHeadersThenWait(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "start")
	http.NewResponseController(w).Flush()
	<-r.Context().Done()
}

func TestUpstreamInFlightEndsWithTheResponseBody(t *testing.T) {
	tarball := strings.Repeat("x", 1<<20)
	sendTarball := func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, tarball) }
	tests := []struct {
		name   string
		method string
		serve  http.HandlerFunc
		open   float64 // in flight between the round trip and end
		end    func(t *testing.T, body io.Reader, cancel context.CancelFunc)
	}{
		{"body closed unread", "GET", sendTarball, 1, nil},
		{"body read to the end", "GET", sendTarball, 1, func(t *testing.T, body io.Reader, _ context.CancelFunc) {
			if b, err := io.ReadAll(body); err != nil || len(b) != len(tarball) {
				t.Fatalf("read %d bytes and %v, want %d bytes and no error", len(b), err, len(tarball))
			}
		}},
		{"body read failed", "GET", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, "partial")
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}, 1, func(t *testing.T, body io.Reader, _ context.CancelFunc) {
			if _, err := io.ReadAll(body); err == nil {
				t.Fatal("read of a body cut short succeeded")
			}
		}},
		{"context canceled with the body open", "GET", sendHeadersThenWait, 1, func(t *testing.T, body io.Reader, cancel context.CancelFunc) {
			cancel()
			if _, err := io.ReadAll(body); err == nil {
				t.Fatal("read after the context was canceled succeeded")
			}
		}},
		{"204 with no body", "GET", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }, 0, nil},
		{"HEAD", "HEAD", sendTarball, 0, nil},
	}
	for _, up := range upstreams {
		for _, tt := range tests {
			t.Run(up.name+"/"+tt.name, func(t *testing.T) {
				telemetrytest.CaptureLogs(t)
				s, rt := up.serve(t, tt.serve)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				resp := openUpstream(t, ctx, rt, tt.method, s, up.proto)
				if got := upstreamInFlight(t, s); got != tt.open {
					t.Errorf("in flight with the response open = %v, want %v", got, tt.open)
				}
				if tt.end != nil {
					tt.end(t, resp.Body, cancel)
					if got := upstreamInFlight(t, s); got != 0 {
						t.Errorf("in flight after the body ended, before Close = %v, want 0", got)
					}
				}
				resp.Body.Close()
				if got := upstreamInFlight(t, s); got != 0 {
					t.Errorf("in flight after Close = %v, want 0", got)
				}
				resp.Body.Close()
				io.ReadAll(resp.Body)
				if got := upstreamInFlight(t, s); got != 0 {
					t.Errorf("in flight after a second Close and a read = %v, want 0", got)
				}
			})
		}
	}
}

func TestUpstreamInFlightEndsWhenTheRoundTripFails(t *testing.T) {
	for _, up := range upstreams {
		t.Run(up.name+"/connection refused", func(t *testing.T) {
			telemetrytest.CaptureLogs(t)
			s, rt := up.serve(t, http.NotFoundHandler())
			s.Close()
			req, _ := http.NewRequest("GET", s.URL+"/left-pad", nil)
			if resp, err := rt.RoundTrip(req); err == nil {
				resp.Body.Close()
				t.Fatal("request to a closed server succeeded")
			}
			if got := upstreamInFlight(t, s); got != 0 {
				t.Errorf("in flight after the round trip failed = %v, want 0", got)
			}
		})
		t.Run(up.name+"/canceled before the response", func(t *testing.T) {
			telemetrytest.CaptureLogs(t)
			s, rt := up.serve(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			failed := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "GET", s.URL+"/left-pad", nil)
				resp, err := rt.RoundTrip(req)
				if err == nil {
					resp.Body.Close()
				}
				failed <- err
			}()
			for deadline := time.Now().Add(5 * time.Second); upstreamInFlight(t, s) != 1; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("in flight = %v 5 s into a round trip awaiting its response, want 1", upstreamInFlight(t, s))
				}
			}
			cancel()
			if err := <-failed; err == nil {
				t.Fatal("round trip canceled before its response succeeded")
			}
			if got := upstreamInFlight(t, s); got != 0 {
				t.Errorf("in flight after the round trip failed = %v, want 0", got)
			}
		})
	}
}

func TestUpstreamInFlightCountsEachOpenBodyOnce(t *testing.T) {
	const n = 5
	for _, up := range upstreams {
		t.Run(up.name, func(t *testing.T) {
			telemetrytest.CaptureLogs(t)
			s, rt := up.serve(t, http.HandlerFunc(sendHeadersThenWait))
			var bodies []io.Closer
			for i := range n {
				resp := openUpstream(t, context.Background(), rt, "GET", s, up.proto)
				bodies = append(bodies, resp.Body)
				if got := upstreamInFlight(t, s); got != float64(i+1) {
					t.Errorf("in flight with %d bodies open = %v, want %d", i+1, got, i+1)
				}
			}
			var wg sync.WaitGroup
			for _, b := range bodies {
				for range 2 {
					wg.Go(func() { b.Close() })
				}
			}
			wg.Wait()
			if got := upstreamInFlight(t, s); got != 0 {
				t.Errorf("in flight after each of %d bodies was closed twice at once = %v, want 0", n, got)
			}
		})
	}
}
