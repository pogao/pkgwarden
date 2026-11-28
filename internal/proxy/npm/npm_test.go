package npm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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
)

type fakeSource map[string][]advisory.Advisory

func (f fakeSource) Lookup(_ context.Context, _ ecosystem.Ecosystem, name string) ([]advisory.Advisory, error) {
	return f[name], nil
}

var (
	old   = time.Now().Add(-30 * 24 * time.Hour).UTC()
	young = time.Now().Add(-2 * 24 * time.Hour).UTC()
)

const npmTime = "2006-01-02T15:04:05.000Z07:00"

func tarballBytes(path string) []byte { return []byte("\x1f\x8b\x08\x00 tarball " + path) }

// legacyPackument has a release that an old npm client published as
// 1.0.0rc1. The registry lists it as 1.0.0-rc1, but its tarball keeps the
// original name. The packument has no latest tag.
const legacyPackument = `{
  "name": "x",
  "dist-tags": {"next": "1.1.0"},
  "versions": {
    "1.0.0-rc1": {"name": "x", "version": "1.0.0-rc1", "dist": {"tarball": "__REGISTRY__/x/-/x-1.0.0rc1.tgz"}},
    "1.1.0": {"name": "x", "version": "1.1.0", "dist": {"tarball": "__REGISTRY__/x/-/x-1.1.0.tgz"}}
  },
  "time": {"created": "__OLD__", "1.0.0-rc1": "__OLD__", "1.1.0": "__YOUNG__"}
}`

func fakeRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	tmpl, err := os.ReadFile("testdata/packument.json")
	if err != nil {
		t.Fatal(err)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			json.NewEncoder(w).Encode(map[string]string{"path": p, "contentType": r.Header.Get("Content-Type"),
				"userAgent": r.Header.Get("User-Agent"), "body": string(body)})
		case p == "/-/v1/search":
			w.Write([]byte(`{"objects":[],"text":"` + r.URL.Query().Get("text") + `"}`))
		case strings.HasSuffix(p, ".tgz"):
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(tarballBytes(p))
		// registry.npmjs.org answers /<name>/ like /<name>.
		case strings.TrimSuffix(p, "/") == "/@acme/widget" || strings.TrimSuffix(p, "/") == "/left-pad":
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("packument requested with Accept %q, want the full document", r.Header.Get("Accept"))
			}
			name := strings.Trim(p, "/")
			doc := strings.NewReplacer(
				"__NAME__", name,
				"__UNSCOPED__", name[strings.LastIndex(name, "/")+1:],
				"__REGISTRY__", srv.URL,
				"__OLD__", old.Format(npmTime),
				"__YOUNG__", young.Format(npmTime),
			).Replace(string(tmpl))
			w.Header().Set("ETag", `W/"upstream"`)
			w.Header().Set("Last-Modified", "Mon, 02 Nov 2026 10:00:00 GMT")
			w.Write([]byte(doc))
		case p == "/x":
			w.Write([]byte(strings.NewReplacer("__REGISTRY__", srv.URL, "__OLD__", old.Format(npmTime), "__YOUNG__", young.Format(npmTime)).Replace(legacyPackument)))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"Not found"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fakeDownloads(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/downloads/point/last-week/@acme/widget" {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"package not found"}`))
			return
		}
		w.Write([]byte(`{"downloads":1234,"start":"2026-10-31","end":"2026-11-06","package":"@acme/widget"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

type env struct {
	proxy *httptest.Server
	reg   *npm.Registry
}

func newEnv(t *testing.T, cooldown time.Duration, src fakeSource) env {
	t.Helper()
	engine := policy.New(policy.Config{Cooldown: cooldown}, src)
	reg := npm.New(npm.Options{
		Registry:  fakeRegistry(t).URL,
		Downloads: fakeDownloads(t).URL,
		Engine:    engine,
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", time.Minute, 64<<20),
	})
	srv := httptest.NewServer(proxy.NewServer(engine, reg))
	t.Cleanup(srv.Close)
	return env{proxy: srv, reg: reg}
}

const week = 7 * 24 * time.Hour

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}

type packumentView struct {
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		HasShrinkwrap *bool `json:"_hasShrinkwrap"`
		Dist          struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	} `json:"versions"`
	Time        map[string]string `json:"time"`
	Readme      string            `json:"readme"`
	Description string            `json:"description"`
}

func TestPackumentHidesBlockedVersions(t *testing.T) {
	e := newEnv(t, week, nil)
	tests := []struct {
		path, name string
	}{
		{"/npm/left-pad", "left-pad"},
		{"/npm/@acme/widget", "@acme/widget"},
		{"/npm/@acme%2fwidget", "@acme/widget"},
		{"/npm/@acme%2Fwidget", "@acme/widget"},
		{"/npm/left-pad/", "left-pad"},
		{"/npm/left-pad/?write=true", "left-pad"},
		{"/npm/@acme/widget/", "@acme/widget"},
		{"/npm/@acme%2fwidget/", "@acme/widget"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			resp, body := get(t, e.proxy.URL+tt.path)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			if d := resp.Header.Get("X-Pkgwarden-Decision"); d != "allow" {
				t.Errorf("X-Pkgwarden-Decision = %q, want allow", d)
			}
			if h := resp.Header.Get("ETag") + resp.Header.Get("Last-Modified"); h != "" {
				t.Errorf("upstream validators forwarded for a rewritten body: %q", h)
			}
			var doc packumentView
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			wantVersions := []string{"0.9.0", "1.0.0", "1.0.1-beta.0", "3.0.0"}
			if got := slices.Sorted(maps.Keys(doc.Versions)); !slices.Equal(got, wantVersions) {
				t.Errorf("versions = %v, want %v", got, wantVersions)
			}
			wantTags := map[string]string{"latest": "1.0.0", "legacy": "0.9.0", "v3": "3.0.0"}
			if !maps.Equal(doc.DistTags, wantTags) {
				t.Errorf("dist-tags = %v, want %v", doc.DistTags, wantTags)
			}
			for _, v := range []string{"1.1.0", "2.0.0-rc.1"} {
				if _, ok := doc.Time[v]; ok {
					t.Errorf("time still lists blocked version %s", v)
				}
			}
			if doc.Time["created"] == "" || doc.Time["1.0.0"] == "" {
				t.Errorf("time lost allowed entries: %v", doc.Time)
			}
			unscoped := tt.name[strings.LastIndex(tt.name, "/")+1:]
			for v, m := range doc.Versions {
				want := e.proxy.URL + "/npm/" + tt.name + "/-/" + unscoped + "-" + v + ".tgz"
				if m.Dist.Tarball != want {
					t.Errorf("version %s tarball = %q, want %q", v, m.Dist.Tarball, want)
				}
				if m.Dist.Integrity == "" || m.HasShrinkwrap == nil {
					t.Errorf("version %s lost upstream fields", v)
				}
			}
			if doc.Readme != "# widget\n\nUse `<Widget />` & enjoy." || doc.Description != "Compare strings <fast> & safe" {
				t.Errorf("unrewritten fields changed: readme %q description %q", doc.Readme, doc.Description)
			}
			if bytes.Contains(body, []byte("\\u003c")) {
				t.Error("body HTML-escapes upstream text")
			}
		})
	}
}

func TestPublicURLWinsForTarballs(t *testing.T) {
	engine := policy.New(policy.Config{Cooldown: week}, fakeSource(nil))
	reg := npm.New(npm.Options{
		Registry:  fakeRegistry(t).URL,
		Downloads: fakeDownloads(t).URL,
		PublicURL: "https://pkgs.example.com/",
		Engine:    engine,
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", time.Minute, 64<<20),
	})
	srv := httptest.NewServer(proxy.NewServer(engine, reg))
	defer srv.Close()
	_, body := get(t, srv.URL+"/npm/left-pad")
	var doc packumentView
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if got, want := doc.Versions["1.0.0"].Dist.Tarball, "https://pkgs.example.com/npm/left-pad/-/left-pad-1.0.0.tgz"; got != want {
		t.Errorf("tarball = %q, want %q", got, want)
	}
}

func TestTarball(t *testing.T) {
	e := newEnv(t, week, nil)
	_, body := get(t, e.proxy.URL+"/npm/@acme%2fwidget")
	var doc packumentView
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}

	t.Run("allowed version streams upstream bytes", func(t *testing.T) {
		for _, name := range []string{"@acme/widget", "left-pad"} {
			unscoped := name[strings.LastIndex(name, "/")+1:]
			resp, got := get(t, e.proxy.URL+"/npm/"+name+"/-/"+unscoped+"-1.0.0.tgz")
			want := tarballBytes("/" + name + "/-/" + unscoped + "-1.0.0.tgz")
			if resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
				t.Errorf("%s: status %d body %q, want 200 %q", name, resp.StatusCode, got, want)
			}
		}
		resp, got := get(t, doc.Versions["1.0.0"].Dist.Tarball)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(got, tarballBytes("/@acme/widget/-/widget-1.0.0.tgz")) {
			t.Errorf("rewritten tarball URL: status %d body %q", resp.StatusCode, got)
		}
	})

	tests := []struct {
		name, path string
		want       []string
	}{
		{"young version", "/npm/@acme/widget/-/widget-1.1.0.tgz", []string{"npm/@acme/widget@1.1.0", "cooldown"}},
		{"young unscoped version", "/npm/left-pad/-/left-pad-2.0.0-rc.1.tgz", []string{"npm/left-pad@2.0.0-rc.1", "cooldown"}},
		{"unpublished version", "/npm/left-pad/-/left-pad-9.9.9.tgz", []string{"unknown-release"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := get(t, e.proxy.URL+tt.path)
			assertBlocked(t, resp, body, tt.want...)
		})
	}
}

func TestTarballNamedAfterUnnormalizedVersion(t *testing.T) {
	e := newEnv(t, week, nil)
	_, body := get(t, e.proxy.URL+"/npm/x")
	var doc packumentView
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	tarball := doc.Versions["1.0.0-rc1"].Dist.Tarball
	if want := e.proxy.URL + "/npm/x/-/x-1.0.0rc1.tgz"; tarball != want {
		t.Fatalf("1.0.0-rc1 tarball = %q, want %q", tarball, want)
	}
	resp, got := get(t, tarball)
	if want := tarballBytes("/x/-/x-1.0.0rc1.tgz"); resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
		t.Errorf("1.0.0-rc1 tarball: status %d body %q, want 200 %q", resp.StatusCode, got, want)
	}
	resp, body = get(t, e.proxy.URL+"/npm/x/-/x-1.1.0.tgz")
	assertBlocked(t, resp, body, "npm/x@1.1.0", "cooldown")
	resp, body = get(t, e.proxy.URL+"/npm/x/-/x-9.9.9.tgz")
	assertBlocked(t, resp, body, "npm/x@9.9.9", "unknown-release")
}

func TestVersionManifest(t *testing.T) {
	e := newEnv(t, week, nil)
	for _, path := range []string{"/npm/@acme/widget/1.0.0", "/npm/@acme%2fwidget/latest"} {
		resp, body := get(t, e.proxy.URL+path)
		var m struct {
			Version string `json:"version"`
			Dist    struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(body, &m); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d body %s", path, resp.StatusCode, body)
		}
		if m.Version != "1.0.0" || !strings.HasPrefix(m.Dist.Tarball, e.proxy.URL+"/npm/") {
			t.Errorf("%s: version %q tarball %q, want 1.0.0 served through the proxy", path, m.Version, m.Dist.Tarball)
		}
	}
	resp, body := get(t, e.proxy.URL+"/npm/@acme/widget/1.1.0")
	assertBlocked(t, resp, body, "npm/@acme/widget@1.1.0", "cooldown")
}

func TestManifestForDroppedTagGivesTargetVerdict(t *testing.T) {
	e := newEnv(t, week, nil)
	tests := []struct {
		path string
		want []string
	}{
		{"/npm/left-pad/next", []string{"npm/left-pad@2.0.0-rc.1", "cooldown"}},
		{"/npm/@acme/widget/next", []string{"npm/@acme/widget@2.0.0-rc.1", "cooldown"}},
		{"/npm/left-pad/nightly", []string{"npm/left-pad@nightly", "unknown-release"}},
		{"/npm/left-pad/9.9.9", []string{"npm/left-pad@9.9.9", "unknown-release"}},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			resp, body := get(t, e.proxy.URL+tt.path)
			assertBlocked(t, resp, body, tt.want...)
		})
	}
}

func TestDistTagsComeFromFilteredPackument(t *testing.T) {
	e := newEnv(t, week, nil)
	for _, path := range []string{"/npm/-/package/left-pad/dist-tags", "/npm/-/package/@acme%2fwidget/dist-tags", "/npm/-/package/@acme/widget/dist-tags"} {
		resp, body := get(t, e.proxy.URL+path)
		var tags map[string]string
		if err := json.Unmarshal(body, &tags); err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d body %s", path, resp.StatusCode, body)
			continue
		}
		want := map[string]string{"latest": "1.0.0", "legacy": "0.9.0", "v3": "3.0.0"}
		if d := resp.Header.Get("X-Pkgwarden-Decision"); !maps.Equal(tags, want) || d != "allow" {
			t.Errorf("%s: tags %v decision %q, want %v allow", path, tags, d, want)
		}
	}
}

func assertBlocked(t *testing.T, resp *http.Response, body []byte, want ...string) {
	t.Helper()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403: %s", resp.StatusCode, body)
	}
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("403 body is not npm's JSON error: %s", body)
	}
	for _, w := range want {
		if !strings.Contains(e.Error, w) {
			t.Errorf("error %q does not mention %q", e.Error, w)
		}
	}
}

func TestPackageWideAdvisoryBlocks(t *testing.T) {
	e := newEnv(t, week, fakeSource{"@acme/widget": {{
		ID: "MAL-2026-0001", Source: "openssf", Kind: advisory.Malicious, Summary: "Malicious code in @acme/widget",
	}}})
	for _, path := range []string{"/npm/@acme%2fwidget", "/npm/@acme/widget/-/widget-1.0.0.tgz", "/npm/-/package/@acme%2fwidget/dist-tags"} {
		resp, body := get(t, e.proxy.URL+path)
		assertBlocked(t, resp, body, "MAL-2026-0001")
	}
	if resp, _ := get(t, e.proxy.URL+"/npm/left-pad"); resp.StatusCode != http.StatusOK {
		t.Errorf("unrelated package status %d", resp.StatusCode)
	}
}

func TestNothingAllowedBlocksWithLatestReasons(t *testing.T) {
	e := newEnv(t, 365*24*time.Hour, nil)
	resp, body := get(t, e.proxy.URL+"/npm/@acme/widget")
	assertBlocked(t, resp, body, "npm/@acme/widget@1.1.0", "cooldown")
}

func TestNothingAllowedWithoutLatestBlocksWithNewestReasons(t *testing.T) {
	e := newEnv(t, 365*24*time.Hour, nil)
	resp, body := get(t, e.proxy.URL+"/npm/x")
	assertBlocked(t, resp, body, "npm/x@1.1.0", "cooldown")
}

func TestPackage(t *testing.T) {
	e := newEnv(t, week, nil)
	pkg, err := e.reg.Package(context.Background(), "@acme/widget")
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Ecosystem != ecosystem.Npm || pkg.Name != "@acme/widget" || pkg.WeeklyDownloads != 1234 {
		t.Errorf("package = %s %q downloads %d", pkg.Ecosystem, pkg.Name, pkg.WeeklyDownloads)
	}
	if d := pkg.Created.Sub(old); d < -time.Millisecond || d > time.Millisecond {
		t.Errorf("created = %v, want %v", pkg.Created, old)
	}
	releases := map[string]policy.Release{}
	for _, r := range pkg.Releases {
		releases[r.Version] = r
	}
	tests := []struct {
		version    string
		publishers []string
		scripts    bool
		published  time.Time
	}{
		{"0.9.0", []string{"alice"}, false, old},
		{"1.0.0", []string{"alice", "bob"}, false, old},
		{"1.1.0", []string{"mallory"}, true, young},
	}
	for _, tt := range tests {
		r, ok := releases[tt.version]
		if !ok {
			t.Errorf("release %s missing", tt.version)
			continue
		}
		if !slices.Equal(r.Publishers, tt.publishers) || r.InstallScripts != tt.scripts || r.Published.Sub(tt.published).Abs() > time.Millisecond {
			t.Errorf("release %s = %+v", tt.version, r)
		}
	}
	if len(releases) != 6 {
		t.Errorf("got %d releases, want 6", len(releases))
	}

	left, err := e.reg.Package(context.Background(), "left-pad")
	if err != nil {
		t.Fatal(err)
	}
	if left.WeeklyDownloads != policy.UnknownDownloads {
		t.Errorf("failed download lookup gave %d, want UnknownDownloads", left.WeeklyDownloads)
	}

	if _, err := e.reg.Package(context.Background(), "no-such-package"); !errors.Is(err, proxy.ErrNotFound) {
		t.Errorf("unknown package error = %v, want ErrNotFound", err)
	}
}

func TestPassthrough(t *testing.T) {
	e := newEnv(t, week, nil)

	resp, body := get(t, e.proxy.URL+"/npm/-/v1/search?text=widget")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"text":"widget"`) {
		t.Errorf("search: status %d body %s", resp.StatusCode, body)
	}

	for _, path := range []string{"/-/npm/v1/security/advisories/bulk", "/-/npm/v1/security/audits", "/-/npm/v1/security/audits/quick"} {
		resp, err := http.Post(e.proxy.URL+"/npm"+path, "application/json", strings.NewReader(`{"left-pad":["1.0.0"]}`))
		if err != nil {
			t.Fatal(err)
		}
		var echo map[string]string
		json.NewDecoder(resp.Body).Decode(&echo)
		resp.Body.Close()
		want := map[string]string{"path": path, "contentType": "application/json", "userAgent": "pkgwarden-test", "body": `{"left-pad":["1.0.0"]}`}
		if resp.StatusCode != http.StatusOK || !maps.Equal(echo, want) {
			t.Errorf("POST %s: status %d upstream saw %v", path, resp.StatusCode, echo)
		}
	}

	for _, req := range []struct{ method, path string }{
		{http.MethodPut, "/npm/left-pad"},
		{http.MethodPost, "/npm/left-pad"},
		{http.MethodDelete, "/npm/-/v1/search"},
	} {
		r, _ := http.NewRequest(req.method, e.proxy.URL+req.path, strings.NewReader("{}"))
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status %d, want 405", req.method, req.path, resp.StatusCode)
		}
	}
}

func TestOnlyRegistryEndpointsPassThrough(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		w.Write([]byte(`{}`))
	}))
	t.Cleanup(upstream.Close)
	engine := policy.New(policy.Config{Cooldown: week}, nil)
	reg := npm.New(npm.Options{
		Registry:  upstream.URL,
		Downloads: upstream.URL,
		Engine:    engine,
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", time.Minute, 64<<20),
	})
	srv := httptest.NewServer(proxy.NewServer(engine, reg))
	t.Cleanup(srv.Close)
	upstreamSaw := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}

	for _, path := range []string{
		"/npm/left-pad/x/y/z", "/npm/left-pad/-/", "/npm/left-pad/1.0.0/", "/npm/@acme/widget/-/widget-1.0.0.zip", "/npm/",
		// registry.npmjs.org answers /-/../left-pad with the unfiltered packument.
		"/npm/-/%2e%2e/left-pad",
		"/npm/-/%2E%2E/left-pad",
		"/npm/-/%2e%2e/left-pad/-/left-pad-1.0.0.tgz",
		"/npm/-/..%2fleft-pad",
		"/npm/-/%2e/ping",
		"/npm/-/%2fping",
		"/npm/-/x%5c..%5cleft-pad",
	} {
		resp, body := get(t, srv.URL+path)
		if saw := upstreamSaw(); resp.StatusCode != http.StatusNotFound || len(saw) != 0 {
			t.Errorf("%s: status %d body %q, upstream saw %v, want 404 without an upstream request", path, resp.StatusCode, body, saw)
		}
	}

	resp, body := get(t, srv.URL+"/npm/-/ping")
	if saw := upstreamSaw(); resp.StatusCode != http.StatusOK || !slices.Equal(saw, []string{"/-/ping"}) {
		t.Errorf("/npm/-/ping: status %d body %q, upstream saw %v, want it relayed", resp.StatusCode, body, saw)
	}
}

func TestPackageWhenDownloadCountsHang(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(hung.Close)
	t.Cleanup(func() { close(release) })
	reg := npm.New(npm.Options{
		Registry:  fakeRegistry(t).URL,
		Downloads: hung.URL,
		Engine:    policy.New(policy.Config{Cooldown: week}, nil),
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", time.Minute, 64<<20),
	})

	start := time.Now()
	pkg, err := reg.Package(context.Background(), "@acme/widget")
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Package took %v, want the download lookup cut short", elapsed)
	}
	if pkg.WeeklyDownloads != policy.UnknownDownloads || len(pkg.Releases) == 0 {
		t.Errorf("downloads %d with %d releases, want UnknownDownloads and the packument's releases", pkg.WeeklyDownloads, len(pkg.Releases))
	}
}

type changingSource struct {
	mu         sync.Mutex
	advisories []advisory.Advisory
}

func (s *changingSource) Lookup(context.Context, ecosystem.Ecosystem, string) ([]advisory.Advisory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.advisories, nil
}

func (s *changingSource) set(a ...advisory.Advisory) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advisories = a
}

func TestPackumentFollowsPolicyAndUpstreamChangesAtOnce(t *testing.T) {
	const cooldown, metadataTTL = time.Hour, 1500 * time.Millisecond
	start := time.Now()
	ripens := start.Add(500 * time.Millisecond)
	var mu sync.Mutex
	published := map[string]time.Time{"1.0.0": old, "1.1.0": ripens.Add(-cooldown)}
	var fetches atomic.Int32
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/p":
			fetches.Add(1)
			mu.Lock()
			defer mu.Unlock()
			versions, times := map[string]any{}, map[string]string{"created": old.Format(npmTime)}
			for v, at := range published {
				versions[v] = map[string]any{"name": "p", "version": v, "dist": map[string]string{"tarball": upstream.URL + "/p/-/p-" + v + ".tgz"}}
				times[v] = at.UTC().Format(npmTime)
			}
			json.NewEncoder(w).Encode(map[string]any{"name": "p", "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": versions, "time": times})
		case strings.HasSuffix(r.URL.Path, ".tgz"):
			w.Write(tarballBytes(r.URL.Path))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)
	src := &changingSource{}
	engine := policy.New(policy.Config{Cooldown: cooldown}, src)
	reg := npm.New(npm.Options{
		Registry:  upstream.URL,
		Downloads: upstream.URL,
		Engine:    engine,
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", metadataTTL, 64<<20),
	})
	srv := httptest.NewServer(proxy.NewServer(engine, reg))
	t.Cleanup(srv.Close)

	check := func(when string, want ...string) {
		t.Helper()
		resp, body := get(t, srv.URL+"/npm/p")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", when, resp.StatusCode, body)
		}
		var doc packumentView
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(maps.Keys(doc.Versions)); !slices.Equal(got, want) {
			t.Errorf("%s: versions = %v, want %v", when, got, want)
		}
	}

	cachePackumentBeforeAnyRewrite := func() {
		if resp, body := get(t, srv.URL+"/npm/p/-/p-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("tarball: status %d: %s", resp.StatusCode, body)
		}
	}
	cachePackumentBeforeAnyRewrite()
	check("in cooldown", "1.0.0")
	time.Sleep(time.Until(ripens.Add(300 * time.Millisecond)))
	check("out of cooldown", "1.0.0", "1.1.0")
	src.set(advisory.Advisory{ID: "MAL-2026-1", Source: "openssf", Kind: advisory.Malicious, Versions: []string{"1.1.0"}})
	check("newly malicious", "1.0.0")
	src.set()
	check("advisory withdrawn", "1.0.0", "1.1.0")
	if n := fetches.Load(); n != 1 {
		t.Errorf("upstream served the packument %d times before its TTL ran out, want 1", n)
	}

	mu.Lock()
	published["1.2.0"] = old
	mu.Unlock()
	time.Sleep(time.Until(start.Add(metadataTTL + 300*time.Millisecond)))
	check("after the metadata TTL", "1.0.0", "1.1.0", "1.2.0")
	if n := fetches.Load(); n != 2 {
		t.Errorf("upstream served the packument %d times, want 2", n)
	}
}

func paddedRegistry(t *testing.T, sizes map[string]struct{ old, young, pad int }) (*httptest.Server, func(name string) int) {
	t.Helper()
	var mu sync.Mutex
	fetches := map[string]int{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		size, ok := sizes[name]
		switch {
		case strings.HasSuffix(r.URL.Path, ".tgz"):
			w.Write(tarballBytes(r.URL.Path))
		case ok:
			mu.Lock()
			fetches[name]++
			mu.Unlock()
			versions, times := map[string]any{}, map[string]string{"created": old.Format(npmTime)}
			add := func(v string, at time.Time) {
				versions[v] = map[string]any{"name": name, "version": v, "readme": strings.Repeat("x", size.pad),
					"dist": map[string]string{"tarball": srv.URL + "/" + name + "/-/" + name + "-" + v + ".tgz"}}
				times[v] = at.Format(npmTime)
			}
			for i := range size.old {
				add(fmt.Sprintf("1.0.%d", i), old)
			}
			for i := range size.young {
				add(fmt.Sprintf("2.0.%d", i), young)
			}
			json.NewEncoder(w).Encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": versions, "time": times})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func(name string) int {
		mu.Lock()
		defer mu.Unlock()
		return fetches[name]
	}
}

func newPaddedEnv(t *testing.T, cacheBytes int64, sizes map[string]struct{ old, young, pad int }) (*httptest.Server, func(string) int) {
	t.Helper()
	upstream, fetches := paddedRegistry(t, sizes)
	engine := policy.New(policy.Config{Cooldown: week}, fakeSource(nil))
	reg := npm.New(npm.Options{
		Registry:  upstream.URL,
		Downloads: upstream.URL,
		Engine:    engine,
		HTTP:      proxy.NewUpstream(http.DefaultClient, "pkgwarden-test", time.Minute, cacheBytes),
	})
	srv := httptest.NewServer(proxy.NewServer(engine, reg))
	t.Cleanup(srv.Close)
	return srv, fetches
}

func getFrom(t *testing.T, host, url string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}

func TestPackumentTooBigToCacheTakesNoCacheBudget(t *testing.T) {
	srv, fetches := newPaddedEnv(t, 30000, map[string]struct{ old, young, pad int }{
		"a":   {old: 1, pad: 13500},
		"b":   {old: 1, pad: 13500},
		"big": {old: 1, young: 6, pad: 3000},
	})
	tarball := func(name string) {
		t.Helper()
		if resp, body := get(t, srv.URL+"/npm/"+name+"/-/"+name+"-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s tarball: status %d: %s", name, resp.StatusCode, body)
		}
	}

	tarball("a")
	tarball("b")
	for range 3 {
		if resp, body := get(t, srv.URL+"/npm/big"); resp.StatusCode != http.StatusOK {
			t.Fatalf("big packument: status %d: %s", resp.StatusCode, body)
		}
	}
	tarball("a")
	tarball("b")

	if n := fetches("big"); n != 3 {
		t.Fatalf("big fetched %d times, want 3: its packument must be too big to cache", n)
	}
	if n := fetches("a") + fetches("b"); n != 2 {
		t.Errorf("a and b fetched %d times, want 2: a packument the cache refused pushed cached ones out", n)
	}
}

func TestClientAddressesDoNotEvictTheirSharedPackument(t *testing.T) {
	srv, fetches := newPaddedEnv(t, 10000, map[string]struct{ old, young, pad int }{
		"p": {old: 1, pad: 3700},
	})

	for i := range 10 {
		host := []string{"a.example", "b.example"}[i%2]
		resp, body := getFrom(t, host, srv.URL+"/npm/p")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d: %s", i, resp.StatusCode, body)
		}
		var doc packumentView
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if got, want := doc.Versions["1.0.0"].Dist.Tarball, "http://"+host+"/npm/p/-/p-1.0.0.tgz"; got != want {
			t.Errorf("request %d: tarball = %q, want %q", i, got, want)
		}
	}

	if n := fetches("p"); n != 1 {
		t.Errorf("upstream served the packument %d times, want 1", n)
	}
}
