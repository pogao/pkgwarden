package main

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pogao/pkgwarden/internal/advisory"
	"github.com/pogao/pkgwarden/internal/ecosystem"
	"github.com/pogao/pkgwarden/internal/policy"
	"github.com/pogao/pkgwarden/internal/proxy"
	"github.com/pogao/pkgwarden/internal/proxy/npm"
	"github.com/pogao/pkgwarden/internal/telemetry/telemetrytest"
)

type noAdvisories struct{}

func (noAdvisories) Lookup(context.Context, ecosystem.Ecosystem, string) ([]advisory.Advisory, error) {
	return nil, nil
}

// TestStalledClientCost measures what npm clients that stop reading a large
// tarball cost pkgwarden. It is a measurement, not a check. pkgwarden is
// built as run builds it: upstreamClient, handlers, and the same
// http.Server timeouts. The fake registry is a TLS HTTP/2 server that allows
// STREAMS streams per connection.
//
//	STALLED=0,3,4,16,64 go test ./cmd/pkgwarden -run StalledClientCost -v -count=1
//	STREAMS=300 STALLED=0,255,256 PROBES=3 go test ...  # connection window
//
// At each level it runs PROBES sequential 4 MiB downloads through
// pkgwarden, then BURST concurrent ones (default 2 × STREAMS, at most 16).
// HOLD=130s waits that long at the last level and measures again.
// TRICKLE=n makes each stalled client read n bytes a second instead.
// HEAPPROFILE=file writes a heap profile at the last level.
func TestStalledClientCost(t *testing.T) {
	levels := os.Getenv("STALLED")
	if levels == "" {
		t.Skip("set STALLED, for example STALLED=0,3,4,16,64")
	}
	streams, _ := strconv.Atoi(cmp.Or(os.Getenv("STREAMS"), "4"))
	probes, _ := strconv.Atoi(cmp.Or(os.Getenv("PROBES"), "10"))
	burst, _ := strconv.Atoi(cmp.Or(os.Getenv("BURST"), strconv.Itoa(min(2*streams, 16))))
	hold, _ := time.ParseDuration(cmp.Or(os.Getenv("HOLD"), "0s"))
	trickle, _ := strconv.Atoi(os.Getenv("TRICKLE"))
	telemetrytest.CaptureLogs(t)

	const bigSize, probeSize = 64 << 20, 4 << 20
	chunk := make([]byte, 32<<10)
	var opened, open, active, sent atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := probeSize
		switch r.URL.Path {
		case "/big":
			io.WriteString(w, `{"name":"big","dist-tags":{"latest":"1.0.1"},"time":{"created":"2020-01-01T00:00:00Z",
				"1.0.0":"2020-01-01T00:00:00Z","1.0.1":"2020-01-01T00:00:00Z"},"versions":{
				"1.0.0":{"name":"big","version":"1.0.0","dist":{"tarball":"https://x/big/-/big-1.0.0.tgz"}},
				"1.0.1":{"name":"big","version":"1.0.1","dist":{"tarball":"https://x/big/-/big-1.0.1.tgz"}}}}`)
			return
		case "/downloads/point/last-week/big":
			io.WriteString(w, `{"downloads":1000000}`)
			return
		case "/big/-/big-1.0.0.tgz":
			size = bigSize
			active.Add(1)
			defer active.Add(-1)
		case "/big/-/big-1.0.1.tgz":
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		for n := 0; n < size; n += len(chunk) {
			m, err := w.Write(chunk)
			if size == bigSize {
				sent.Add(int64(m))
			}
			if err != nil {
				return
			}
		}
	}))
	up.EnableHTTP2 = true
	up.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: streams}
	up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			opened.Add(1)
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	up.StartTLS()
	t.Cleanup(up.Close)

	engine := policy.New(policy.Config{}, noAdvisories{})
	client := upstreamClient(up.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	app := proxy.NewServer(engine, npm.New(npm.Options{Registry: up.URL, Downloads: up.URL, Engine: engine,
		HTTP: proxy.NewUpstream(client, "pkgwarden-test", 5*time.Minute, 256<<20)}))
	mainHandler, _ := handlers(app, false, 4608)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mainHandler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()

	probe := func() (time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/npm/big/-/big-1.0.1.tgz", nil)
		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		if err == nil && n != probeSize {
			err = fmt.Errorf("status %d, %d bytes", resp.StatusCode, n)
		}
		return time.Since(start), err
	}
	// A stalled client sends its request, reads the status line, and then
	// never reads again, but keeps its connection open.
	var stalled []net.Conn
	t.Cleanup(func() {
		for _, c := range stalled {
			c.Close()
		}
	})
	stall := func() {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
		fmt.Fprintf(c, "GET /npm/big/-/big-1.0.0.tgz HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
		if line, err := bufio.NewReaderSize(c, 16).ReadString('\n'); err != nil || !strings.Contains(line, " 200 ") {
			t.Fatalf("stalled client %d: %q, %v", len(stalled), line, err)
		}
		if trickle > 0 {
			go func() {
				buf := make([]byte, trickle)
				for range time.Tick(time.Second) {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
				}
			}()
		}
	}
	// settle waits until want big downloads are open upstream and the fake
	// registry has stopped sending, because every one of them is stalled.
	settle := func(want int64) {
		if trickle > 0 {
			for active.Load() != want {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(5 * time.Second)
			return
		}
		last, still := int64(-1), 0
		for deadline := time.Now().Add(2 * time.Minute); still < 4; time.Sleep(250 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("never settled: %d big downloads open upstream, want %d", active.Load(), want)
			}
			if s := sent.Load(); active.Load() == want && s == last {
				still++
			} else {
				last, still = s, 0
			}
		}
	}
	liveHeap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	measure := func(label string, base uint64) {
		dialed := opened.Load()
		var lat []time.Duration
		var errs []string
		for range probes {
			d, err := probe()
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			lat = append(lat, d)
		}
		var mu sync.Mutex
		var burstMax time.Duration
		var wg sync.WaitGroup
		for range burst {
			wg.Go(func() {
				d, err := probe()
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err.Error())
				}
				burstMax = max(burstMax, d)
			})
		}
		wg.Wait()
		slices.Sort(lat)
		p50, pmax := "-", "-"
		if len(lat) > 0 {
			p50, pmax = lat[len(lat)/2].Round(100*time.Microsecond).String(), lat[len(lat)-1].Round(100*time.Microsecond).String()
		}
		n := active.Load()
		heap := float64(liveHeap()-base) / (1 << 20)
		perStream := "-"
		if n > 0 {
			perStream = fmt.Sprintf("%.2f", heap/float64(n))
		}
		first := ""
		if len(errs) > 0 {
			first = errs[0]
		}
		t.Logf("%-12s streams=%-4d conns dialed=%-3d after probes=%-3d closed=%-2d inflight=%-4.0f probe p50=%-8s max=%-8s burst(%d) max=%-8s heap+%.1f MiB (%s/stream) sent/stream=%.2f MiB errors=%d/%d %s",
			label, n, dialed, opened.Load(), opened.Load()-open.Load(), telemetrytest.Value(t, "pkgwarden_http_requests_in_flight", nil),
			p50, pmax, burst, burstMax.Round(100*time.Microsecond), heap, perStream,
			float64(sent.Load())/max(float64(n), 1)/(1<<20), len(errs), probes+burst, first)
	}

	if _, err := probe(); err != nil {
		t.Fatalf("warm-up probe: %v", err)
	}
	base := liveHeap()
	t.Logf("fake registry allows %d streams per connection; big tarball %d MiB, probe %d MiB", streams, bigSize>>20, probeSize>>20)
	for _, l := range strings.Split(levels, ",") {
		n, _ := strconv.Atoi(l)
		for len(stalled) < n {
			stall()
		}
		settle(int64(n))
		measure(fmt.Sprintf("stalled=%d", n), base)
	}
	if hold > 0 {
		time.Sleep(hold)
		measure(fmt.Sprintf("after %s", hold), base)
		stalled[0].SetReadDeadline(time.Now().Add(time.Second))
		n, err := stalled[0].Read(make([]byte, 64<<10))
		t.Logf("stalled client 1 reads %d bytes after %s (err %v)", n, hold, err)
	}
	if p := os.Getenv("HEAPPROFILE"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		pprof.Lookup("heap").WriteTo(f, 0)
		f.Close()
	}
	if len(stalled) > 0 {
		stalled[0].Close()
		stalled = stalled[1:]
		for deadline := time.Now().Add(10 * time.Second); active.Load() != int64(len(stalled)); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("closing a stalled client left %d big downloads open upstream, want %d", active.Load(), len(stalled))
			}
		}
		d, err := probe()
		t.Logf("after 1 stalled client hangs up: %d open upstream, probe took %s, err %v", active.Load(), d.Round(100*time.Microsecond), err)
	}
}
