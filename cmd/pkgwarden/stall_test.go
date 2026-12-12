package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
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

const bigTarballSize = 64 << 20

// download is one download of a 64 MiB npm tarball through pkgwarden, built
// as run builds it, from a TLS HTTP/2 fake registry. The client has read the
// response header and none of the body.
type download struct {
	conn net.Conn
	body *bufio.Reader
	// ended receives the bytes the fake registry sent once its response
	// ends, because it finished or because pkgwarden reset the stream.
	ended chan int
	// started is when the client read the status line.
	started time.Time

	httpInFlight, upstreamInFlight func() float64
	baseHTTP, baseUpstream         float64
}

// startDownload serves pkgwarden on ln and starts a download over the
// connection that dial returns.
func startDownload(t *testing.T, stallTimeout time.Duration, ln net.Listener, dial func() (net.Conn, error)) *download {
	t.Helper()
	old := proxy.RelayStallTimeout
	proxy.RelayStallTimeout = stallTimeout
	// Cleanups run last in, first out, so this one runs after the servers
	// close. Each test waits for its download's request to end first, so no
	// relay still reads the timeout.
	t.Cleanup(func() { proxy.RelayStallTimeout = old })
	telemetrytest.CaptureLogs(t)

	d := &download{ended: make(chan int, 1)}
	chunk := make([]byte, 32<<10)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			io.WriteString(w, `{"name":"big","dist-tags":{"latest":"1.0.0"},
				"time":{"created":"2020-01-01T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z"},
				"versions":{"1.0.0":{"name":"big","version":"1.0.0","dist":{"tarball":"https://x/big/-/big-1.0.0.tgz"}}}}`)
		case "/downloads/point/last-week/big":
			io.WriteString(w, `{"downloads":1000000}`)
		case "/big/-/big-1.0.0.tgz":
			w.Header().Set("Content-Length", strconv.Itoa(bigTarballSize))
			n := 0
			for n < bigTarballSize {
				m, err := w.Write(chunk)
				n += m
				if err != nil {
					break
				}
			}
			d.ended <- n
		default:
			http.NotFound(w, r)
		}
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)

	engine := policy.New(policy.Config{}, noAdvisories{})
	client := upstreamClient(up.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	app := proxy.NewServer(engine, npm.New(npm.Options{Registry: up.URL, Downloads: up.URL, Engine: engine,
		HTTP: proxy.NewUpstream(client, "pkgwarden-test", time.Minute, 1<<20)}))
	mainHandler, _ := handlers(app, false, 4608)
	srv := &http.Server{Handler: mainHandler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	host := strings.TrimPrefix(up.URL, "https://")
	d.httpInFlight = func() float64 { return telemetrytest.Value(t, "pkgwarden_http_requests_in_flight", nil) }
	d.upstreamInFlight = func() float64 {
		return telemetrytest.Value(t, "pkgwarden_upstream_requests_in_flight", map[string]string{"host": host})
	}
	d.baseHTTP, d.baseUpstream = d.httpInFlight(), d.upstreamInFlight()

	conn, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	d.conn = conn
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, "GET /npm/big/-/big-1.0.0.tgz HTTP/1.1\r\nHost: pkgwarden.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	d.body = bufio.NewReaderSize(conn, 16)
	if line, err := d.body.ReadString('\n'); err != nil || !strings.Contains(line, " 200 ") {
		t.Fatalf("status line %q, %v", line, err)
	}
	d.started = time.Now()
	for {
		line, err := d.body.ReadString('\n')
		if err != nil {
			t.Fatalf("reading the response header: %v", err)
		}
		if line == "\r\n" {
			return d
		}
	}
}

// waitForRequestsToEnd waits until both in-flight gauges are back where they
// were before the download.
func (d *download) waitForRequestsToEnd(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		h, u := d.httpInFlight(), d.upstreamInFlight()
		if h == d.baseHTTP && u == d.baseUpstream {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %v, pkgwarden_http_requests_in_flight = %v (want %v) and pkgwarden_upstream_requests_in_flight = %v (want %v)",
				within, h, d.baseHTTP, u, d.baseUpstream)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDownloadDropsAClientThatStopsReading(t *testing.T) {
	const stallTimeout = 2 * time.Second
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := startDownload(t, stallTimeout, ln, func() (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) })

	var sent int
	select {
	case sent = <-d.ended:
	case <-time.After(stallTimeout + 10*time.Second):
		t.Fatalf("the upstream response was still open %v after the client stopped reading", time.Since(d.started).Round(time.Millisecond))
	}
	took := time.Since(d.started)
	if took < stallTimeout/2 || took > stallTimeout+3*time.Second {
		t.Errorf("the upstream response ended %v after the client stopped reading, want about %v", took.Round(time.Millisecond), stallTimeout)
	}
	if sent == bigTarballSize {
		t.Errorf("the fake registry sent all %d bytes to a client that stopped reading", sent)
	}
	d.waitForRequestsToEnd(t, time.Second)

	// pkgwarden closed the connection, so the client reads what the sockets
	// still hold and then reaches the end.
	d.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := io.Copy(io.Discard, d.body)
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatalf("the client's connection was still open: read %d bytes, then %v", n, err)
	}
	if n >= bigTarballSize {
		t.Errorf("the client read %d bytes after pkgwarden dropped it, want fewer than the %d-byte file", n, bigTarballSize)
	}
}

// pipeListener gives pkgwarden one end of a net.Pipe for each dial. A pipe
// buffers nothing, so pkgwarden's write ends as soon as the client has read
// it. Over loopback TCP, a client reading 64 KiB a second gets data in bursts
// about 5 seconds apart on macOS and 14 seconds apart on Linux, longer than a
// timeout short enough for a unit test, because of when the kernel lets a
// blocked writer continue.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	close sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.close.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial() (net.Conn, error) {
	server, client := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

func TestDownloadKeepsAClientThatReadsSlowly(t *testing.T) {
	const stallTimeout = 2 * time.Second
	ln := newPipeListener()
	d := startDownload(t, stallTimeout, ln, ln.dial)

	// Read 64 KiB a second, 8 KiB at a time, for twice the timeout. Each
	// 32 KiB that pkgwarden writes takes the client half a second.
	const rate, piece = 64 << 10, 8 << 10
	buf := make([]byte, piece)
	read := 0
	tick := time.NewTicker(time.Second * piece / rate)
	defer tick.Stop()
	for time.Since(d.started) < 2*stallTimeout {
		<-tick.C
		d.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := io.ReadFull(d.body, buf)
		read += n
		if err != nil {
			t.Fatalf("after %v and %d bytes at %d KiB/s: %v", time.Since(d.started).Round(time.Millisecond), read, rate>>10, err)
		}
	}
	select {
	case sent := <-d.ended:
		t.Errorf("the upstream response ended after %d bytes while the client read %d KiB a second", sent, rate>>10)
	default:
	}
	if got := d.httpInFlight() - d.baseHTTP; got != 1 {
		t.Errorf("pkgwarden_http_requests_in_flight rose by %v during the download, want 1", got)
	}

	d.conn.Close()
	select {
	case <-d.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream response was still open 5s after the client hung up")
	}
	d.waitForRequestsToEnd(t, time.Second)
}
