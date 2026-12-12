package policy

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pogao/pkgwarden/internal/advisory"
	"github.com/pogao/pkgwarden/internal/ecosystem"
)

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func daysAgo(n int) time.Time { return testNow.Add(-time.Duration(n) * 24 * time.Hour) }

type fakeSource struct {
	advs []advisory.Advisory
	err  error
}

func (f fakeSource) Lookup(context.Context, ecosystem.Ecosystem, string) ([]advisory.Advisory, error) {
	return f.advs, f.err
}

func newTestEngine(cfg Config, src advisory.Source) *Engine {
	if src == nil {
		src = fakeSource{}
	}
	e := New(cfg, src)
	e.now = func() time.Time { return testNow }
	return e
}

// shown returns the findings a client is told about: those as strict as the
// verdict, matching what the proxy prints.
func shown(v Verdict) []Finding {
	if v.Decision == Allow {
		return nil
	}
	var out []Finding
	for _, f := range v.Findings {
		if f.Decision >= v.Decision {
			out = append(out, f)
		}
	}
	return out
}

func shownRules(v Verdict) []Rule {
	var out []Rule
	for _, f := range shown(v) {
		out = append(out, f.Rule)
	}
	slices.Sort(out)
	return out
}

func sortedRules(rs ...Rule) []Rule {
	slices.Sort(rs)
	return rs
}

func shownText(v Verdict) string {
	var parts []string
	for _, f := range shown(v) {
		parts = append(parts, string(f.Rule)+": "+f.Reason)
	}
	return strings.Join(parts, "; ")
}

func assertDecision(t *testing.T, a *Assessment, version string, want Decision) Verdict {
	t.Helper()
	v := a.Release(version)
	if v.Decision != want {
		t.Errorf("%s: decision %s, want %s (findings %+v)", version, v.Decision, want, v.Findings)
	}
	return v
}

func assertMentions(t *testing.T, v Verdict, substrings ...string) {
	t.Helper()
	text := shownText(v)
	for _, s := range substrings {
		if !strings.Contains(text, s) {
			t.Errorf("reasons %q do not mention %q", text, s)
		}
	}
}

func TestCooldown(t *testing.T) {
	e := newTestEngine(Config{Cooldown: 7 * 24 * time.Hour}, nil)
	a := e.Assess(context.Background(), &Package{
		Ecosystem: ecosystem.Npm, Name: "left-pad",
		Releases: []Release{
			{Version: "1.0.0", Published: daysAgo(30)},
			{Version: "1.1.0", Published: daysAgo(2)},
			{Version: "1.2.0"},
			{Version: "1.3.0", Published: testNow.Add(3 * time.Hour)},
		},
	})
	assertDecision(t, a, "1.0.0", Allow)
	assertMentions(t, assertDecision(t, a, "1.1.0", Block), "cooldown: published 2d ago")
	assertMentions(t, assertDecision(t, a, "1.2.0", Block), "cooldown: publish time unknown")
	future := assertDecision(t, a, "1.3.0", Block)
	assertMentions(t, future, "cooldown: published 0s ago, inside the 7d cooldown")
	if text := shownText(future); strings.Contains(text, "-") {
		t.Errorf("reasons %q show a negative age", text)
	}
}

func TestCooldownJudgesEachFile(t *testing.T) {
	pkg := &Package{
		Ecosystem: ecosystem.PyPI, Name: "demo",
		Releases: []Release{
			{Version: "0.9", Published: daysAgo(60), Files: []File{{"demo-0.9.tar.gz", daysAgo(60)}, {"demo-0.9-py3-none-any.whl", daysAgo(40)}}},
			{Version: "1.0", Published: daysAgo(30), Files: []File{{"demo-1.0.tar.gz", daysAgo(30)}, {"demo-1.0-py3-none-any.whl", daysAgo(2)}, {"demo-1.0-cp313-cp313-win_amd64.whl", time.Time{}}}},
			{Version: "1.1", Published: daysAgo(3), Files: []File{{"demo-1.1.tar.gz", daysAgo(3)}, {"demo-1.1-py3-none-any.whl", daysAgo(1)}}},
		},
	}
	a := newTestEngine(Config{Cooldown: 7 * 24 * time.Hour}, nil).Assess(context.Background(), pkg)

	if v := a.Release("0.9"); v.Decision != Allow || len(v.Findings) != 0 {
		t.Errorf("0.9 with every file old: %+v, want allow with no findings", v)
	}
	if v := a.File("0.9", "demo-0.9-py3-none-any.whl"); v.Decision != Allow {
		t.Errorf("old file of 0.9: %+v, want allow", v)
	}

	wheel := "demo-1.0-py3-none-any.whl: published 2d ago, inside the 7d cooldown"
	undated := "demo-1.0-cp313-cp313-win_amd64.whl: publish time unknown, so the cooldown cannot be verified"
	release := assertDecision(t, a, "1.0", Warn)
	assertMentions(t, release, "cooldown: "+wheel, "cooldown: "+undated)
	if v := a.File("1.0", "demo-1.0.tar.gz"); v.Decision != Warn || shownText(v) != shownText(release) {
		t.Errorf("old sdist of 1.0: %s %q, want the release's warnings", v.Decision, shownText(v))
	}
	if v := a.File("1.0", "demo-1.0-py3-none-any.whl"); v.Decision != Block || shownText(v) != "cooldown: "+wheel {
		t.Errorf("young wheel of 1.0: %s %q, want a block naming it", v.Decision, shownText(v))
	}
	if v := a.File("1.0", "demo-1.0-cp313-cp313-win_amd64.whl"); v.Decision != Block || shownText(v) != "cooldown: "+undated {
		t.Errorf("undated wheel of 1.0: %s %q, want a block naming it", v.Decision, shownText(v))
	}

	young := "cooldown: published 3d ago, inside the 7d cooldown"
	if v := a.File("1.1", "demo-1.1-py3-none-any.whl"); v.Decision != Block || shownText(v) != young {
		t.Errorf("file of a release inside the cooldown: %s %q, want only the release's block %q", v.Decision, shownText(v), young)
	}

	off := newTestEngine(Config{}, nil).Assess(context.Background(), pkg)
	if v := off.File("1.0", "demo-1.0-cp313-cp313-win_amd64.whl"); v.Decision != Allow {
		t.Errorf("cooldown off: %+v, want allow", v)
	}
}

func TestCooldownCountsFromTheLaterOfPublishedAndFirstSeen(t *testing.T) {
	e := newTestEngine(Config{Cooldown: 7 * 24 * time.Hour}, nil)
	seen := daysAgo(2).Add(-4*time.Hour - 3*time.Second)
	a := e.Assess(context.Background(), &Package{
		Ecosystem: ecosystem.Go, Name: "example.com/m",
		Releases: []Release{
			{Version: "v1.0.0", Published: daysAgo(30), FirstSeen: seen},
			{Version: "v1.1.0", Published: daysAgo(30), FirstSeen: daysAgo(20)},
			{Version: "v1.2.0", Published: daysAgo(3), FirstSeen: daysAgo(40)},
			{Version: "v1.3.0", FirstSeen: daysAgo(40)},
			{Version: "v1.4.0", Published: daysAgo(30), FirstSeen: seen, Files: []File{{"old", daysAgo(30)}}},
			{Version: "v1.5.0", Published: daysAgo(30), FirstSeen: daysAgo(20), Files: []File{{"old", daysAgo(30)}, {"new", daysAgo(2)}}},
		},
	})
	v := assertDecision(t, a, "v1.0.0", Block)
	if want := "cooldown: first seen upstream 2d4h ago (" + seen.Format(time.RFC3339) + "), inside the 7d cooldown"; shownText(v) != want {
		t.Errorf("reasons %q, want %q", shownText(v), want)
	}
	assertDecision(t, a, "v1.1.0", Allow)
	assertMentions(t, assertDecision(t, a, "v1.2.0", Block), "cooldown: published 3d ago, inside the 7d cooldown")
	assertMentions(t, assertDecision(t, a, "v1.3.0", Block), "cooldown: publish time unknown")
	if v := a.File("v1.4.0", "old"); v.Decision != Block || !strings.Contains(shownText(v), "first seen upstream") {
		t.Errorf("old file of a release first seen inside the cooldown: %s %q, want the release's block", v.Decision, shownText(v))
	}
	assertDecision(t, a, "v1.5.0", Warn)
	if v := a.File("v1.5.0", "new"); v.Decision != Block || shownText(v) != "cooldown: new: published 2d ago, inside the 7d cooldown" {
		t.Errorf("young file of a release first seen long ago: %s %q, want a block by its own upload", v.Decision, shownText(v))
	}
}

func TestAdvisories(t *testing.T) {
	releases := []Release{
		{Version: "1.0.0", Published: daysAgo(400)},
		{Version: "1.1.0", Published: daysAgo(300)},
	}
	vuln := func(sev advisory.Severity) advisory.Advisory {
		return advisory.Advisory{ID: "GHSA-aaaa-bbbb-cccc", Source: "ghsa", Kind: advisory.Vulnerability, Severity: sev, Versions: []string{"1.0.0"}}
	}
	malicious := advisory.Advisory{ID: "MAL-2026-1", Source: "openssf", Kind: advisory.Malicious, Versions: []string{"1.1.0"}}
	everything := advisory.Advisory{ID: "MAL-2026-2", Source: "osv", Kind: advisory.Malicious}

	tests := []struct {
		name      string
		advs      []advisory.Advisory
		threshold advisory.Severity
		want      map[string]Decision
		mention   string
	}{
		{"critical blocks at high", []advisory.Advisory{vuln(advisory.SeverityCritical)}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Block, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (critical vulnerability, via ghsa)"},
		{"high blocks at high", []advisory.Advisory{vuln(advisory.SeverityHigh)}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Block, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (high vulnerability, via ghsa)"},
		{"medium warns at high", []advisory.Advisory{vuln(advisory.SeverityMedium)}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (medium vulnerability, via ghsa)"},
		{"low warns at high", []advisory.Advisory{vuln(advisory.SeverityLow)}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (low vulnerability, via ghsa)"},
		{"unrated warns at high", []advisory.Advisory{vuln(advisory.SeverityUnknown)}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (unrated vulnerability, via ghsa)"},
		{"low blocks at low", []advisory.Advisory{vuln(advisory.SeverityLow)}, advisory.SeverityLow,
			map[string]Decision{"1.0.0": Block, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (low vulnerability, via ghsa)"},
		{"unrated warns at low", []advisory.Advisory{vuln(advisory.SeverityUnknown)}, advisory.SeverityLow,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (unrated vulnerability, via ghsa)"},
		{"high warns at critical", []advisory.Advisory{vuln(advisory.SeverityHigh)}, advisory.SeverityCritical,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (high vulnerability, via ghsa)"},
		{"critical warns when no threshold is set", []advisory.Advisory{vuln(advisory.SeverityCritical)}, advisory.SeverityUnknown,
			map[string]Decision{"1.0.0": Warn, "1.1.0": Allow}, "advisory/vulnerability: GHSA-aaaa-bbbb-cccc (critical vulnerability, via ghsa)"},
		{"unrated malicious blocks at high", []advisory.Advisory{malicious}, advisory.SeverityHigh,
			map[string]Decision{"1.0.0": Allow, "1.1.0": Block}, "advisory/malicious: MAL-2026-1 (malicious, via openssf)"},
		{"malicious blocks when no threshold is set", []advisory.Advisory{malicious}, advisory.SeverityUnknown,
			map[string]Decision{"1.0.0": Allow, "1.1.0": Block}, "advisory/malicious: MAL-2026-1 (malicious, via openssf)"},
		{"advisory without versions or ranges blocks every release", []advisory.Advisory{everything}, advisory.SeverityUnknown,
			map[string]Decision{"1.0.0": Block, "1.1.0": Block}, "advisory/malicious: MAL-2026-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEngine(Config{BlockSeverity: tt.threshold}, fakeSource{advs: tt.advs})
			a := e.Assess(context.Background(), &Package{Ecosystem: ecosystem.Npm, Name: "left-pad", Releases: releases})
			for version, want := range tt.want {
				v := assertDecision(t, a, version, want)
				if want != Allow {
					assertMentions(t, v, tt.mention)
				}
			}
		})
	}
}

func TestAdvisoryWithoutVersionsBlocksThePackage(t *testing.T) {
	e := newTestEngine(Config{}, fakeSource{advs: []advisory.Advisory{{ID: "MAL-2026-3", Source: "openssf", Kind: advisory.Malicious}}})
	a := e.Assess(context.Background(), &Package{Ecosystem: ecosystem.PyPI, Name: "evil", Releases: []Release{{Version: "0.1", Published: daysAgo(90)}}})
	if a.Package.Decision != Block {
		t.Errorf("package decision %s, want block", a.Package.Decision)
	}
}

func TestAdvisoryLookupFailure(t *testing.T) {
	src := fakeSource{
		advs: []advisory.Advisory{{ID: "MAL-2026-4", Source: "osv", Kind: advisory.Malicious, Versions: []string{"2.0.0"}}},
		err:  errors.New("ghsa: 503 Service Unavailable"),
	}
	pkg := &Package{Ecosystem: ecosystem.Npm, Name: "left-pad", Releases: []Release{
		{Version: "1.0.0", Published: daysAgo(400)},
		{Version: "2.0.0", Published: daysAgo(300)},
	}}

	t.Run("fails closed by default", func(t *testing.T) {
		a := newTestEngine(Config{}, src).Assess(context.Background(), pkg)
		assertMentions(t, assertDecision(t, a, "1.0.0", Block), "advisory-lookup: advisory lookup failed: ghsa: 503")
	})
	t.Run("fail open warns and still applies partial results", func(t *testing.T) {
		a := newTestEngine(Config{FailOpen: true}, src).Assess(context.Background(), pkg)
		assertMentions(t, assertDecision(t, a, "1.0.0", Warn), "advisory lookup failed")
		assertMentions(t, assertDecision(t, a, "2.0.0", Block), "MAL-2026-4")
	})
}

type sourceByName map[string][]advisory.Advisory

func (s sourceByName) Lookup(_ context.Context, _ ecosystem.Ecosystem, name string) ([]advisory.Advisory, error) {
	return s[name], nil
}

func TestAdvisoriesUnderBothNames(t *testing.T) {
	both := advisory.Advisory{ID: "GO-2026-1", Source: "osv", Kind: advisory.Malicious, Ecosystem: ecosystem.Go, Versions: []string{"v1.0.0"}}
	src := sourceByName{
		"github.com/a/b": {both, {ID: "GO-2026-2", Source: "osv", Kind: advisory.Malicious, Ecosystem: ecosystem.Go, Versions: []string{"v1.1.0"}}},
		"github.com/A/b": {both, {ID: "GO-2026-3", Source: "osv", Kind: advisory.Malicious, Ecosystem: ecosystem.Go, Versions: []string{"v1.2.0"}}},
	}
	pkg := &Package{Ecosystem: ecosystem.Go, Name: "github.com/A/b", Canonical: "github.com/a/b", Releases: []Release{
		{Version: "v1.0.0", Published: daysAgo(90)},
		{Version: "v1.1.0", Published: daysAgo(60)},
		{Version: "v1.2.0", Published: daysAgo(30)},
		{Version: "v1.3.0", Published: daysAgo(10)},
	}}
	a := newTestEngine(Config{}, src).Assess(context.Background(), pkg)
	if v := assertDecision(t, a, "v1.0.0", Block); len(v.Findings) != 1 {
		t.Errorf("an advisory filed under both names gave %d findings, want 1: %+v", len(v.Findings), v.Findings)
	}
	assertMentions(t, assertDecision(t, a, "v1.1.0", Block), "GO-2026-2")
	assertMentions(t, assertDecision(t, a, "v1.2.0", Block), "GO-2026-3")
	assertDecision(t, a, "v1.3.0", Allow)
}

// BenchmarkAssessDjangoSized matches advisories at the scale OSV reports for
// django: 448 releases, and 320 advisories that enumerate about 18,000
// affected versions and carry about 590 ranges.
func BenchmarkAssessDjangoSized(b *testing.B) {
	var releases []Release
	for major := 1; major <= 4; major++ {
		for minor := range 16 {
			for _, suffix := range []string{"a1", "b1", "rc1", "", ".1", ".2", ".3"} {
				releases = append(releases, Release{Version: fmt.Sprintf("%d.%d%s", major, minor, suffix), Published: daysAgo(400)})
			}
		}
	}
	rng := rand.New(rand.NewPCG(1, 1))
	var advs []advisory.Advisory
	for i := range 320 {
		n := 20 + rng.IntN(75)
		start := rng.IntN(len(releases) - n)
		adv := advisory.Advisory{
			ID: fmt.Sprintf("PYSEC-%d", i), Source: "osv", Severity: advisory.SeverityHigh, Ecosystem: ecosystem.PyPI,
			Ranges: []advisory.Range{{Introduced: "0", Fixed: releases[start+n].Version}},
		}
		for _, r := range releases[start : start+n] {
			adv.Versions = append(adv.Versions, r.Version)
		}
		if rng.IntN(100) < 85 {
			adv.Ranges = append(adv.Ranges, advisory.Range{Introduced: releases[start].Version, LastAffected: releases[start+n-1].Version})
		}
		advs = append(advs, adv)
	}
	e := newTestEngine(Config{BlockSeverity: advisory.SeverityHigh}, fakeSource{advs: advs})
	pkg := &Package{Ecosystem: ecosystem.PyPI, Name: "django", Releases: releases}

	a := e.Assess(context.Background(), pkg)
	findings := 0
	for _, r := range releases {
		findings += len(a.Release(r.Version).Findings)
	}
	if findings == 0 {
		b.Fatal("no release matched an advisory")
	}
	for b.Loop() {
		e.Assess(context.Background(), pkg)
	}
	b.ReportMetric(float64(findings), "findings/op")
}

func TestAllowlistBypassesEveryCheck(t *testing.T) {
	cfg := Config{
		Cooldown:   7 * 24 * time.Hour,
		Heuristics: defaultHeuristics(),
		Allow:      map[ecosystem.Ecosystem][]string{ecosystem.PyPI: {"internal_tool"}},
	}
	src := fakeSource{advs: []advisory.Advisory{{ID: "MAL-2026-5", Kind: advisory.Malicious}}}
	a := newTestEngine(cfg, src).Assess(context.Background(), &Package{
		Ecosystem: ecosystem.PyPI, Name: "Internal.Tool", WeeklyDownloads: 0,
		Releases: []Release{
			{Version: "1.0", Published: daysAgo(1)},
			{Version: "0.9", Published: daysAgo(90), Files: []File{{"internal_tool-0.9.tar.gz", daysAgo(90)}, {"internal_tool-0.9-py3-none-any.whl", daysAgo(1)}}},
		},
	})
	assertDecision(t, a, "1.0", Allow)
	if v := a.File("0.9", "internal_tool-0.9-py3-none-any.whl"); v.Decision != Allow {
		t.Errorf("young file of an allowlisted package: %+v, want allow", v)
	}
}

func TestAllowlistMatchesNpmNamesExactly(t *testing.T) {
	cfg := Config{Allow: map[ecosystem.Ecosystem][]string{ecosystem.Npm: {"jquery"}}}
	src := fakeSource{advs: []advisory.Advisory{{ID: "MAL-2026-6", Kind: advisory.Malicious}}}
	for name, want := range map[string]Decision{"jquery": Allow, "jQuery": Block} {
		a := newTestEngine(cfg, src).Assess(context.Background(), &Package{
			Ecosystem: ecosystem.Npm, Name: name,
			Releases: []Release{{Version: "1.0.0", Published: daysAgo(100)}},
		})
		assertDecision(t, a, "1.0.0", want)
	}
}

func TestUnknownReleaseIsBlocked(t *testing.T) {
	a := newTestEngine(Config{}, nil).Assess(context.Background(), &Package{
		Ecosystem: ecosystem.Cargo, Name: "serde", Releases: []Release{{Version: "1.0.0", Published: daysAgo(900)}},
	})
	assertMentions(t, assertDecision(t, a, "9.9.9", Block), "unknown-release: version 9.9.9 is not published upstream")
}

// defaultHeuristics mirrors the CLI defaults.
func defaultHeuristics() HeuristicsConfig {
	return HeuristicsConfig{Enabled: true, NewPackageAge: 30 * 24 * time.Hour, LowWeeklyDownloads: 100, WarnScore: 30, BlockScore: 70}
}

func assessHeuristics(pkg *Package) *Assessment {
	return newTestEngine(Config{Heuristics: defaultHeuristics()}, nil).Assess(context.Background(), pkg)
}

func TestHeuristicsBlockTyposquatScenario(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "lodahs", Created: daysAgo(3), WeeklyDownloads: 12,
		Releases: []Release{{Version: "4.17.21", Published: daysAgo(3), Publishers: []string{"evil"}}},
	})
	v := assertDecision(t, a, "4.17.21", Block)
	if got, want := shownRules(v), sortedRules(RuleTyposquat, RuleNewPackage, RuleLowDownloads, RuleHeuristicScore); !slices.Equal(got, want) {
		t.Errorf("shown rules %v, want %v", got, want)
	}
	assertMentions(t, v,
		`resembles popular package "lodash"`,
		"first published 3d ago",
		"12 downloads last week",
		"scores 110", "block threshold 70")
}

func TestHeuristicsAllowEstablishedPopularPackage(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "lodash", Created: daysAgo(5000), WeeklyDownloads: 60_000_000,
		Releases: []Release{
			{Version: "4.17.20", Published: daysAgo(2000), Publishers: []string{"jdalton"}},
			{Version: "4.17.21", Published: daysAgo(1900), Publishers: []string{"jdalton"}},
		},
	})
	for _, version := range []string{"4.17.20", "4.17.21"} {
		if v := assertDecision(t, a, version, Allow); len(v.Findings) != 0 {
			t.Errorf("%s: unexpected findings %+v", version, v.Findings)
		}
	}
}

func TestHeuristicsMaintainerChangeAffectsOnlyThatRelease(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(900), WeeklyDownloads: 5000,
		Releases: []Release{
			{Version: "1.2.0", Published: daysAgo(10), Publishers: []string{"mallory"}},
			{Version: "1.0.0", Published: daysAgo(800), Publishers: []string{"alice"}},
			{Version: "1.1.0", Published: daysAgo(400), Publishers: []string{"Alice"}},
		},
	})
	assertDecision(t, a, "1.0.0", Allow)
	assertDecision(t, a, "1.1.0", Allow)
	v := assertDecision(t, a, "1.2.0", Warn)
	assertMentions(t, v, `published by "mallory", who never published an earlier release`, "warn threshold 30")
}

func TestHeuristicsUndatedReleaseCountsAsEarlierPublisher(t *testing.T) {
	tests := []struct {
		name  string
		first Release
	}{
		{"undated", Release{Version: "1.0.0", Publishers: []string{"eve"}}},
		{"dated", Release{Version: "1.0.0", Published: daysAgo(800), Publishers: []string{"eve"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := assessHeuristics(&Package{
				Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(900), WeeklyDownloads: 5000,
				Releases: []Release{
					tt.first,
					{Version: "1.1.0", Published: daysAgo(400), Publishers: []string{"alice"}},
					{Version: "1.2.0", Published: daysAgo(10), Publishers: []string{"eve"}},
				},
			})
			assertMentions(t, assertDecision(t, a, "1.1.0", Warn), `published by "alice", who never published an earlier release`)
			for _, version := range []string{"1.0.0", "1.2.0"} {
				if v := a.Release(version); len(v.Findings) != 0 {
					t.Errorf("%s: unexpected findings %+v", version, v.Findings)
				}
			}
		})
	}
}

func TestHeuristicsMaintainerChangeNamesEachPublisherOnce(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(900), WeeklyDownloads: 5000,
		Releases: []Release{
			{Version: "1.0.0", Published: daysAgo(800), Publishers: []string{"alice"}},
			{Version: "1.1.0", Published: daysAgo(10), Publishers: []string{"carol", "Carol"}},
		},
	})
	assertMentions(t, assertDecision(t, a, "1.1.0", Warn), `published by "carol", who never published an earlier release`)
}

func TestHeuristicsWarnBand(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(10), WeeklyDownloads: 5000,
		Releases: []Release{{Version: "0.1.0", Published: daysAgo(10)}},
	})
	if a.Package.Decision != Warn {
		t.Errorf("package decision %s, want warn", a.Package.Decision)
	}
	v := assertDecision(t, a, "0.1.0", Warn)
	if got, want := shownRules(v), sortedRules(RuleNewPackage, RuleHeuristicScore); !slices.Equal(got, want) {
		t.Errorf("shown rules %v, want %v", got, want)
	}
	assertMentions(t, v, "first published 10d ago, under the 30d new-package age", "scores 30", "warn threshold 30")
}

func TestHeuristicsReleaseSignalsEscalateOverPackageWarning(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(20), WeeklyDownloads: 5000,
		Releases: []Release{
			{Version: "1.0.0", Published: daysAgo(20), Publishers: []string{"alice"}},
			{Version: "1.0.1", Published: daysAgo(1), Publishers: []string{"alice", "mallory"}, InstallScripts: true},
		},
	})
	assertDecision(t, a, "1.0.0", Warn)
	v := assertDecision(t, a, "1.0.1", Block)
	if got, want := shownRules(v), sortedRules(RuleNewPackage, RuleMaintainerChange, RuleInstallScripts, RuleHeuristicScore); !slices.Equal(got, want) {
		t.Errorf("shown rules %v, want %v", got, want)
	}
	assertMentions(t, v,
		"first published 20d ago",
		`published by "mallory"`,
		"runs install scripts, which the previous release 1.0.0 did not",
		"scores 75", "block threshold 70")
}

func TestHeuristicsQuietCases(t *testing.T) {
	tests := []struct {
		name string
		pkg  Package
	}{
		{"install scripts alone stay under the warn threshold", Package{
			Created: daysAgo(900), WeeklyDownloads: 5000,
			Releases: []Release{
				{Version: "1.0.0", Published: daysAgo(800)},
				{Version: "1.1.0", Published: daysAgo(10), InstallScripts: true},
			},
		}},
		{"install scripts kept from the previous release", Package{
			Created: daysAgo(900), WeeklyDownloads: 5000,
			Releases: []Release{
				{Version: "1.0.0", Published: daysAgo(800), InstallScripts: true},
				{Version: "1.1.0", Published: daysAgo(10), InstallScripts: true, Publishers: []string{"bob"}},
			},
		}},
		{"unknown download counts are not low", Package{
			Created: daysAgo(900), WeeklyDownloads: UnknownDownloads,
			Releases: []Release{{Version: "1.0.0", Published: daysAgo(800)}},
		}},
		{"maintainer change needs publishers on earlier releases", Package{
			Created: daysAgo(900), WeeklyDownloads: 5000,
			Releases: []Release{
				{Version: "1.0.0", Published: daysAgo(800)},
				{Version: "1.1.0", Published: daysAgo(10), Publishers: []string{"mallory"}},
			},
		}},
		{"unknown creation and publish times are not new", Package{
			WeeklyDownloads: 5000,
			Releases:        []Release{{Version: "1.0.0"}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := tt.pkg
			pkg.Ecosystem, pkg.Name = ecosystem.Npm, "acme-widgets"
			a := assessHeuristics(&pkg)
			for _, r := range pkg.Releases {
				if v := a.Release(r.Version); len(v.Findings) != 0 {
					t.Errorf("%s: unexpected findings %+v", r.Version, v.Findings)
				}
			}
		})
	}
}

func TestHeuristicsNewPackageFallsBackToFirstRelease(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.PyPI, Name: "acme-widgets", WeeklyDownloads: UnknownDownloads,
		Releases: []Release{
			{Version: "0.2", Published: daysAgo(2)},
			{Version: "0.1", Published: daysAgo(5)},
		},
	})
	v := assertDecision(t, a, "0.2", Warn)
	if got, want := shownRules(v), sortedRules(RuleNewPackage, RuleHeuristicScore); !slices.Equal(got, want) {
		t.Errorf("shown rules %v, want %v (unknown downloads must not count as low)", got, want)
	}
	assertMentions(t, v, "first published 5d ago")
}

func TestHeuristicsFirstReleaseWithInstallScripts(t *testing.T) {
	a := assessHeuristics(&Package{
		Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(5), WeeklyDownloads: 5000,
		Releases: []Release{{Version: "0.1.0", Published: daysAgo(5), InstallScripts: true}},
	})
	assertMentions(t, assertDecision(t, a, "0.1.0", Warn), "first release runs install scripts", "release scores 45")
}

func TestIndexedPackageSeesChangedAdvisories(t *testing.T) {
	pkg := Package{Ecosystem: ecosystem.Npm, Name: "widget", WeeklyDownloads: UnknownDownloads, Releases: []Release{
		{Version: "1.0.0", Published: daysAgo(400)},
		{Version: "2.0.0", Published: daysAgo(300)},
	}}
	pkg.Index()
	src := &fakeSource{advs: []advisory.Advisory{{ID: "MAL-1", Kind: advisory.Malicious, Ecosystem: ecosystem.Npm,
		Ranges: []advisory.Range{{Introduced: "0", Fixed: "2.0.0"}}}}}
	e := newTestEngine(Config{}, src)
	blocked := func(e *Engine) []bool {
		cp := pkg
		a := e.Assess(context.Background(), &cp)
		return []bool{!a.Allowed("1.0.0"), !a.Allowed("2.0.0")}
	}
	if got := blocked(e); !slices.Equal(got, []bool{true, false}) {
		t.Fatalf("with MAL-1 fixed in 2.0.0, blocked = %v, want [true false]", got)
	}
	src.advs = append(src.advs, advisory.Advisory{ID: "MAL-2", Kind: advisory.Malicious, Ecosystem: ecosystem.Npm, Versions: []string{"2.0.0"}})
	if got := blocked(e); !slices.Equal(got, []bool{true, true}) {
		t.Errorf("after MAL-2 named 2.0.0, blocked = %v, want [true true]", got)
	}
	if got := blocked(newTestEngine(Config{}, fakeSource{})); !slices.Equal(got, []bool{false, false}) {
		t.Errorf("another engine with no advisories blocked %v, want [false false]", got)
	}
}

var heuristicsOn = HeuristicsConfig{Enabled: true, NewPackageAge: 7 * 24 * time.Hour, LowWeeklyDownloads: 100, WarnScore: 30, BlockScore: 70}

func TestIndexedPackageLeavesCooldownOnTime(t *testing.T) {
	pkg := Package{Ecosystem: ecosystem.Npm, Name: "finalhandler", WeeklyDownloads: 1 << 20, Created: daysAgo(400), Releases: []Release{
		{Version: "1.0.0", Published: daysAgo(400)},
		{Version: "1.1.0", Published: daysAgo(6)},
	}}
	pkg.Index()
	e := newTestEngine(Config{Cooldown: 7 * 24 * time.Hour, Heuristics: heuristicsOn}, nil)
	assess := func() *Assessment {
		cp := pkg
		return e.Assess(context.Background(), &cp)
	}
	assertMentions(t, assertDecision(t, assess(), "1.1.0", Block), "cooldown: published 6d ago")
	e.now = func() time.Time { return testNow.Add(25 * time.Hour) }
	assertDecision(t, assess(), "1.1.0", Allow)
}

func TestReassessingAnIndexedPackageCostsTheSameForAnyName(t *testing.T) {
	allocs := func(name string) (float64, *Assessment) {
		pkg := Package{Ecosystem: ecosystem.Npm, Name: name, WeeklyDownloads: 1 << 20, Created: daysAgo(400), Releases: []Release{
			{Version: "1.0.0", Published: daysAgo(400)},
		}}
		pkg.Index()
		e := newTestEngine(Config{Heuristics: heuristicsOn}, nil)
		var a *Assessment
		n := testing.AllocsPerRun(20, func() {
			cp := pkg
			a = e.Assess(context.Background(), &cp)
		})
		return n, a
	}
	listed, _ := allocs("express")
	unlisted, _ := allocs("finalhandler")
	t.Logf("reassessing an indexed package allocated %.0f times for express, %.0f for finalhandler", listed, unlisted)
	if unlisted > listed+4 {
		t.Errorf("reassessing an indexed finalhandler allocated %.0f times, express %.0f: the typosquat scan of an unlisted name runs on every assessment", unlisted, listed)
	}
	_, typo := allocs("expresss")
	if !slices.Contains(shownRules(typo.Package), RuleTyposquat) {
		t.Errorf("reassessed indexed expresss shows %v, want the typosquat finding", shownRules(typo.Package))
	}
}

func BenchmarkAssessIndexed(b *testing.B) {
	for _, n := range []int{300, 4000} {
		b.Run(fmt.Sprintf("releases=%d", n), func(b *testing.B) {
			pkg := Package{Ecosystem: ecosystem.Npm, Name: "finalhandler", WeeklyDownloads: 1 << 20, Created: daysAgo(400)}
			for i := range n {
				pkg.Releases = append(pkg.Releases, Release{Version: fmt.Sprintf("1.%d.0", i), Published: daysAgo(400), Publishers: []string{"alice"}})
			}
			pkg.Index()
			advs := []advisory.Advisory{{ID: "GHSA-1", Kind: advisory.Vulnerability, Ecosystem: ecosystem.Npm, Ranges: []advisory.Range{{Introduced: "0", Fixed: "1.20.0"}}}}
			e := newTestEngine(Config{Cooldown: 7 * 24 * time.Hour, Heuristics: heuristicsOn}, fakeSource{advs: advs})
			for b.Loop() {
				cp := pkg
				e.Assess(context.Background(), &cp).Release("1.7.0")
			}
		})
	}
}

// verdictsPackage has releases with every kind of release finding: advisories
// that warn or block, by version and by range, heuristic signals, a release
// and a file inside the cooldown, and a release with no publish time.
func verdictsPackage() Package {
	return Package{Ecosystem: ecosystem.Npm, Name: "acme-widgets", Created: daysAgo(900), WeeklyDownloads: 5000, Releases: []Release{
		{Version: "1.0.0", Published: daysAgo(800), Publishers: []string{"alice"}},
		{Version: "1.1.0", Published: daysAgo(600), Publishers: []string{"alice"}},
		{Version: "1.2.0", Published: daysAgo(500), Publishers: []string{"alice"}},
		{Version: "1.3.0", Published: daysAgo(400), Publishers: []string{"alice"}},
		{Version: "1.4.0", Published: daysAgo(300), Publishers: []string{"mallory"}},
		{Version: "1.5.0", Published: daysAgo(200), Publishers: []string{"eve"}, InstallScripts: true},
		{Version: "1.6.0", Published: daysAgo(100), Publishers: []string{"alice"},
			Files: []File{{"acme-1.6.0.tgz", daysAgo(100)}, {"acme-1.6.0-extra.tgz", daysAgo(1)}}},
		{Version: "1.7.0", Published: daysAgo(2), Publishers: []string{"alice"}},
		{Version: "1.8.0", Publishers: []string{"alice"}},
	}}
}

var verdictsAdvisories = []advisory.Advisory{
	{ID: "GHSA-low", Kind: advisory.Vulnerability, Severity: advisory.SeverityLow, Ecosystem: ecosystem.Npm,
		Ranges: []advisory.Range{{Introduced: "0", Fixed: "1.1.0"}}},
	{ID: "GHSA-medium", Kind: advisory.Vulnerability, Severity: advisory.SeverityMedium, Ecosystem: ecosystem.Npm, Versions: []string{"1.1.0", "1.7.0"}},
	{ID: "GHSA-high", Kind: advisory.Vulnerability, Severity: advisory.SeverityHigh, Ecosystem: ecosystem.Npm, Versions: []string{"1.2.0"}},
	{ID: "MAL-release", Kind: advisory.Malicious, Ecosystem: ecosystem.Npm, Versions: []string{"1.3.0"}},
}

// TestAllowedAgreesWithTheVerdict checks that Allowed and FileAllowed,
// which skip building findings, reach the decision Release and File report,
// for every reason a release or file can be blocked or let through.
func TestAllowedAgreesWithTheVerdict(t *testing.T) {
	cfg := Config{Cooldown: 7 * 24 * time.Hour, BlockSeverity: advisory.SeverityHigh, Heuristics: defaultHeuristics()}
	tests := []struct {
		name string
		cfg  func(*Config)
		pkg  func(*Package)
		src  advisory.Source
	}{
		{name: "release findings only"},
		{name: "heuristics off", cfg: func(c *Config) { c.Heuristics = HeuristicsConfig{} }},
		{name: "package warns as new", pkg: func(p *Package) { p.Created = daysAgo(10) }},
		{name: "package blocked by an advisory without versions",
			src: fakeSource{advs: append(slices.Clip(verdictsAdvisories), advisory.Advisory{ID: "MAL-package", Kind: advisory.Malicious})}},
		{name: "advisory lookup fails closed", src: fakeSource{advs: verdictsAdvisories, err: errors.New("osv: 503")}},
		{name: "advisory lookup fails open", cfg: func(c *Config) { c.FailOpen = true },
			src: fakeSource{advs: verdictsAdvisories, err: errors.New("osv: 503")}},
		{name: "allowlisted", cfg: func(c *Config) { c.Allow = map[ecosystem.Ecosystem][]string{ecosystem.Npm: {"acme-widgets"}} }},
	}
	blockedBy := make(map[Rule]bool)
	var warnedAllowed, fileHeldBack bool
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, pkg, src := cfg, verdictsPackage(), tt.src
			if tt.cfg != nil {
				tt.cfg(&c)
			}
			if tt.pkg != nil {
				tt.pkg(&pkg)
			}
			if src == nil {
				src = fakeSource{advs: verdictsAdvisories}
			}
			a := newTestEngine(c, src).Assess(context.Background(), &pkg)
			versions := []string{"9.9.9"}
			for _, r := range pkg.Releases {
				versions = append(versions, r.Version)
			}
			for _, version := range versions {
				v := a.Release(version)
				if got, want := a.Allowed(version), v.Decision != Block; got != want {
					t.Errorf("Allowed(%s) = %v, but Release decides %s (findings %+v)", version, got, v.Decision, v.Findings)
				}
				for _, f := range v.Findings {
					if v.Decision == Block && f.Decision == Block {
						blockedBy[f.Rule] = true
					}
				}
				warnedAllowed = warnedAllowed || v.Decision == Warn
				names := []string{"unlisted.tgz"}
				if i := slices.IndexFunc(pkg.Releases, func(r Release) bool { return r.Version == version }); i >= 0 {
					for _, f := range pkg.Releases[i].Files {
						names = append(names, f.Name)
					}
				}
				for _, name := range names {
					fv := a.File(version, name)
					if got, want := a.FileAllowed(version, name), fv.Decision != Block; got != want {
						t.Errorf("FileAllowed(%s, %s) = %v, but File decides %s (findings %+v)", version, name, got, fv.Decision, fv.Findings)
					}
					fileHeldBack = fileHeldBack || (fv.Decision == Block && v.Decision != Block)
				}
			}
		})
	}
	for _, rule := range []Rule{RuleCooldown, RuleVulnerability, RuleMalicious, RuleAdvisoryLookup, RuleHeuristicScore, RuleUnknownRelease} {
		if !blockedBy[rule] {
			t.Errorf("no release was blocked by %s, so the comparison does not cover it", rule)
		}
	}
	if !warnedAllowed || !fileHeldBack {
		t.Errorf("a warned release: %v, a file held back in a release past the cooldown: %v; want both covered", warnedAllowed, fileHeldBack)
	}
}

// findingsPackage is an indexed package of n releases that nearly all carry
// findings: a vulnerability that warns on all but the last 10, a maintainer
// change on every 10th, and the last release inside the cooldown.
func findingsPackage(n int) (*Package, *Engine) {
	pkg := &Package{Ecosystem: ecosystem.Npm, Name: "finalhandler", WeeklyDownloads: 1 << 20, Created: daysAgo(4000)}
	for i := range n {
		publisher := "alice"
		if i%10 == 9 {
			publisher = fmt.Sprintf("maintainer-%d", i)
		}
		pkg.Releases = append(pkg.Releases, Release{Version: fmt.Sprintf("1.%d.0", i), Published: daysAgo(n + 1 - i), Publishers: []string{publisher}})
	}
	pkg.Index()
	advs := []advisory.Advisory{{ID: "GHSA-1", Kind: advisory.Vulnerability, Severity: advisory.SeverityMedium, Ecosystem: ecosystem.Npm,
		Ranges: []advisory.Range{{Introduced: "0", Fixed: fmt.Sprintf("1.%d.0", n-10)}}}}
	return pkg, newTestEngine(Config{Cooldown: 7 * 24 * time.Hour, BlockSeverity: advisory.SeverityHigh, Heuristics: defaultHeuristics()}, fakeSource{advs: advs})
}

func TestAllowedBuildsNothing(t *testing.T) {
	pkg, e := findingsPackage(300)
	a := e.Assess(context.Background(), pkg)
	findings := 0
	for _, r := range pkg.Releases {
		findings += len(a.Release(r.Version).Findings)
	}
	if findings < len(pkg.Releases) {
		t.Fatalf("%d releases carry only %d findings", len(pkg.Releases), findings)
	}
	n := testing.AllocsPerRun(20, func() {
		for _, r := range pkg.Releases {
			a.Allowed(r.Version)
			a.FileAllowed(r.Version, "package.tgz")
		}
	})
	if n != 0 {
		t.Errorf("Allowed and FileAllowed over %d releases with %d findings allocated %.0f times, want 0", len(pkg.Releases), findings, n)
	}
}

// BenchmarkAssessAndAllowEveryRelease is the policy work of an npm metadata
// request: assess the package, then ask Allowed about every release. Its
// allocations should match assess alone.
func BenchmarkAssessAndAllowEveryRelease(b *testing.B) {
	pkg, e := findingsPackage(300)
	ctx := context.Background()
	b.Run("assess", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			cp := *pkg
			e.Assess(ctx, &cp)
		}
	})
	b.Run("assess+allowed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			cp := *pkg
			a := e.Assess(ctx, &cp)
			for _, r := range cp.Releases {
				a.Allowed(r.Version)
			}
		}
	})
}
