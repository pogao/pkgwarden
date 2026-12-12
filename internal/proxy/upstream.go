// Package proxy holds the pieces shared by every ecosystem adapter: upstream
// HTTP access, policy enforcement responses, and the top-level server.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/pogao/pkgwarden/internal/cache"
	"github.com/pogao/pkgwarden/internal/telemetry"
)

// ErrNotFound reports that the upstream registry has no such resource.
var ErrNotFound = errors.New("not found upstream")

// StatusError is an unexpected upstream HTTP status.
type StatusError struct {
	URL    string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: unexpected status %d", e.URL, e.Status)
}

const maxMetadataBytes = 128 << 20

// fetchTimeout bounds a shared metadata fetch, body included.
const fetchTimeout = 2 * time.Minute

// DownloadsTimeout bounds a download-count lookup, which only feeds
// heuristics and must not stall an install when the stats API is slow. A
// lookup that runs out of time counts as policy.UnknownDownloads.
const DownloadsTimeout = 5 * time.Second

// RelayStallTimeout is how long Relay and ServeArtifact wait for a client to
// accept the next chunk of an upstream response. A client that takes longer
// is dropped, and the upstream response is closed. It is a variable only so
// that tests can shorten it.
var RelayStallTimeout = time.Minute

// Upstream fetches from upstream registries. Metadata fetched through Fetch
// or FetchParsed is cached briefly and concurrent identical requests share
// one round trip. An adapter keeps what it derives from a parsed document
// with that document, through its Doc. Artifacts go through Open and are
// never cached, and neither are POSTs.
type Upstream struct {
	client    *http.Client
	userAgent string
	budget    int64
	meta      *cache.TTL[string, document]
	group     singleflight.Group
}

type document struct {
	v    any
	size int64
	doc  *Doc
	kept map[string]document
}

func (d document) weight() int64 {
	return d.size + entryOverhead + keptWeight(d.kept)
}

func keptWeight(kept map[string]document) int64 {
	var w int64
	for k, d := range kept {
		w += int64(len(k)) + d.weight()
	}
	return w
}

// entryOverhead approximates what the cache spends on an entry besides its
// key and value, so that tiny documents still count against the budget.
const entryOverhead = 256

// NewUpstream returns an Upstream that caches metadata for metaTTL, holding
// at most cacheBytes of it.
func NewUpstream(client *http.Client, userAgent string, metaTTL time.Duration, cacheBytes int64) *Upstream {
	meta := cache.NewWeighted(metaTTL, cacheBytes, func(key string, d document) int64 {
		return int64(len(key)) + d.weight()
	})
	return &Upstream{client: client, userAgent: userAgent, budget: cacheBytes, meta: meta}
}

// Fetch returns the body of a metadata document. A 404 or 410 yields ErrNotFound.
func (u *Upstream) Fetch(ctx context.Context, url string, header http.Header) ([]byte, error) {
	v, err := u.fetch(ctx, header.Get("Accept")+" "+url, url, header, func(b []byte) (document, error) {
		return document{v: b, size: int64(len(b))}, nil
	})
	b, _ := v.([]byte)
	return b, err
}

// FetchParsed is Fetch for a document that callers use only in parsed
// form. It caches parse's result in place of the body. parse runs once for
// each download, shared by concurrent callers, and returns the size in bytes
// of what it made. parse also gets the download's Doc, through which callers
// keep what they derive from the result. Every caller must parse a URL and
// Accept header the same way.
func FetchParsed[T any](ctx context.Context, u *Upstream, url string, header http.Header, parse func(*Doc, []byte) (T, int64, error)) (T, error) {
	key := "parsed " + header.Get("Accept") + " " + url
	v, err := u.fetch(ctx, key, url, header, func(b []byte) (document, error) {
		d := &Doc{u: u, key: key}
		v, size, err := parse(d, b)
		return document{v: v, size: size, doc: d}, err
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return v.(T), nil
}

// Doc is one download of a document that FetchParsed parsed. Values kept
// with a Doc live in that download's cache entry. They count against the
// metadata budget with it, never evict it, and leave the cache with it.
// While the cache does not hold this download, because it refused it,
// dropped it, or replaced it with a newer one, Keep keeps nothing and Kept
// finds nothing.
type Doc struct {
	u   *Upstream
	key string
}

// Kept returns the value that Keep last stored under key with d.
func (d *Doc) Kept(key string) (any, bool) {
	e, ok := d.u.meta.Get(d.key)
	if !ok || e.doc != d {
		return nil, false
	}
	k, ok := e.kept[key]
	return k.v, ok
}

// Keep stores v, which weighs size bytes, under key with d, in place of what
// was kept there before. The values kept with one Doc weigh at most half
// the budget together, so with their document, which Set holds to half,
// they never take more than the whole cache. A caller replaces a value it
// can no longer use, so when v does not fit, Keep drops the old one too.
func (d *Doc) Keep(key string, v any, size int64) {
	d.u.meta.Update(d.key, func(e document) (document, bool) {
		if e.doc != d {
			return e, false
		}
		kept := map[string]document{key: {v: v, size: size}}
		for k, kd := range e.kept {
			if k != key {
				kept[k] = kd
			}
		}
		if 2*keptWeight(kept) > d.u.budget {
			delete(kept, key)
		}
		e.kept = kept
		return e, true
	})
}

func (u *Upstream) fetch(ctx context.Context, key, url string, header http.Header, parse func([]byte) (document, error)) (any, error) {
	if d, ok := u.meta.Get(key); ok {
		telemetry.RecordCache("metadata", true)
		slog.DebugContext(ctx, "metadata cache hit", "url", url)
		return d.v, nil
	}
	telemetry.RecordCache("metadata", false)
	fetched := false
	ch := u.group.DoChan(key, func() (any, error) {
		fetched = true
		// The fetch is shared, so it must outlive the request that started
		// it. WithoutCancel keeps that request's ID for the upstream log line.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		resp, err := u.Open(ctx, url, header)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
			return nil, fmt.Errorf("GET %s: %w", url, ErrNotFound)
		case resp.StatusCode != http.StatusOK:
			return nil, &StatusError{URL: url, Status: resp.StatusCode}
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w", url, err)
		}
		d, err := parse(b)
		if err != nil {
			return nil, err
		}
		u.meta.Set(key, d)
		return d.v, nil
	})
	var res singleflight.Result
	select {
	case res = <-ch:
	case <-ctx.Done():
		return nil, fmt.Errorf("GET %s: %w", url, ctx.Err())
	}
	if !fetched {
		// The upstream line for this fetch carries the request ID of the
		// request that started it.
		slog.DebugContext(ctx, "joined in-flight fetch", "url", url)
	}
	return res.Val, res.Err
}

// FetchJSON fetches a metadata document and decodes it into v.
func (u *Upstream) FetchJSON(ctx context.Context, url string, v any) error {
	b, err := u.Fetch(ctx, url, http.Header{"Accept": {"application/json"}})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("decode %s: %w", url, err)
	}
	return nil
}

// Open issues an uncached GET and returns the response whatever its status.
// The caller closes the body.
func (u *Upstream) Open(ctx context.Context, url string, header http.Header) (*http.Response, error) {
	return u.send(ctx, http.MethodGet, url, header, nil)
}

// Post sends body in a POST and returns the response whatever its status.
// The caller closes the body.
func (u *Upstream) Post(ctx context.Context, url string, header http.Header, body io.Reader) (*http.Response, error) {
	return u.send(ctx, http.MethodPost, url, header, body)
}

func (u *Upstream) send(ctx context.Context, method, url string, header http.Header, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	req.Header.Set("User-Agent", u.userAgent)
	return u.client.Do(req)
}

var relayHeaders = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Range", "Accept-Ranges",
	"ETag", "Last-Modified", "Cache-Control", "Repr-Digest", "Digest",
}

// Relay copies an upstream response to w, without the body when req is a
// HEAD request.
func Relay(w http.ResponseWriter, req *http.Request, resp *http.Response) {
	relay(w, req, resp)
}

// ServeArtifact relays an upstream response carrying a release's file and,
// when upstream answered 200 or 206 to a request that is not a HEAD, counts
// the file and the bytes copied in the artifact metrics.
func ServeArtifact(w http.ResponseWriter, req *http.Request, s Subject, resp *http.Response) {
	n, err := relay(w, req, resp)
	if req.Method == http.MethodHead || resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return
	}
	telemetry.RecordArtifact(string(s.Ecosystem), n)
	if err != nil {
		slog.WarnContext(req.Context(), "artifact relay interrupted", "ecosystem", string(s.Ecosystem), "package", s.Name,
			"version", s.Version, "bytes", n, "err", err)
	}
}

func relay(w http.ResponseWriter, req *http.Request, resp *http.Response) (int64, error) {
	for _, h := range relayHeaders {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// net/http discards a HEAD response body, so copying it would download
	// the whole file for nothing. The caller closes the unread body, which
	// ends the upstream transfer.
	if req.Method == http.MethodHead {
		return 0, nil
	}
	// net/http notices a client that hangs up, but not one that keeps its
	// connection open and stops reading. A write to that client blocks for
	// good, and the download holds its upstream stream and request slot
	// until then (#74). The caller closes the body, which resets the stream.
	rc := http.NewResponseController(w)
	n, err := io.Copy(stallWriter{w, rc}, resp.Body)
	if err == nil {
		// net/http writes what it still buffers after the handler returns,
		// which can be long after the last chunk's deadline.
		rc.SetWriteDeadline(time.Now().Add(RelayStallTimeout))
	}
	return n, err
}

// stallWriter fails a write that the client does not accept within
// RelayStallTimeout. net/http clears the deadline once the response ends.
type stallWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (s stallWriter) Write(p []byte) (int, error) {
	s.rc.SetWriteDeadline(time.Now().Add(RelayStallTimeout))
	return s.w.Write(p)
}

// WriteError maps an upstream failure to a response.
func WriteError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
}
