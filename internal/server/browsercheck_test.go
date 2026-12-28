package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/foxgirlsorg/tamamo/internal/config"
	"github.com/foxgirlsorg/tamamo/internal/core"
)

// fxReport is what a real browser with fxUA would send for c.
func fxReport(c core.ChallengeClaims) *core.BrowserReport {
	return &core.BrowserReport{
		Layout: core.NewLayoutTask(c.R).Answer(), UserAgent: fxUA, Language: "en",
		Worker: &core.WorkerReport{UserAgent: fxUA, Language: "en"},
	}
}

func fxLang(r *http.Request) { r.Header.Set("Accept-Language", "en") }

func fxBrowserEnv(t *testing.T, challenge string, mutate func(c *config.Config)) *fxEnv {
	return fxNew(t, func(c *config.Config) {
		c.Protection.Challenge = challenge
		if mutate != nil {
			mutate(c)
		}
	})
}

func (e *fxEnv) passClaims(w *httptest.ResponseRecorder) (p core.PassClaims) {
	e.t.Helper()
	c := e.passCookie(w)
	if c == nil {
		e.t.Fatalf("no pass: %d %s", w.Code, w.Body)
	}
	if err := e.s.state().pass.Verify(c.Value, &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestBrowserOnly(t *testing.T) {
	e := fxBrowserEnv(t, "browser", nil)
	tok, c := e.issue("/")
	if c.T != "browser" || c.D != 0 {
		t.Fatalf("claims %+v", c)
	}
	if b := e.get("/").Body.String(); !strings.Contains(b, "/browser.js") || strings.Contains(b, "tm-s-difficulty") {
		t.Error("the page should load browser.js and hide the difficulty")
	}
	body := map[string]any{"token": tok, "browser": fxReport(c)}
	w := e.verify(body, fxLang)
	first := e.passClaims(w)
	if first.T != "browser" || first.D != 0 {
		t.Fatalf("pass %+v", first)
	}
	if !e.proxied(e.get("/", e.passCookie(w))) {
		t.Error("the pass doesn't open the site")
	}
	// Redeeming it again later gains nothing and isn't remembered.
	now := time.Now().Add(20 * time.Minute)
	e.s.now = func() time.Time { return now }
	if again := e.passClaims(e.verify(body, fxLang)); again.E != first.E {
		t.Errorf("second pass runs until %d, first until %d", again.E, first.E)
	}
	if n := len(e.s.used.m); n != 0 {
		t.Errorf("%d entries in the used list", n)
	}
}

func TestBothChecksAreNeeded(t *testing.T) {
	e := fxBrowserEnv(t, "pow+browser", nil)
	tok, c := e.issue("/")
	if c.T != "pow+browser" || c.D != 1 {
		t.Fatalf("claims %+v", c)
	}
	for name, body := range map[string]map[string]any{
		"puzzle missing": {"token": tok, "browser": fxReport(c)},
		"puzzle wrong":   {"token": tok, "nonce": fxWrongNonce(c), "browser": fxReport(c)},
	} {
		if w := e.verify(body, fxLang); w.Code != http.StatusForbidden || e.passCookie(w) != nil {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := e.verify(map[string]any{"token": tok, "nonce": fxSolve(t, c)}, fxLang); w.Code != http.StatusForbidden {
		t.Errorf("browser report missing: %d", w.Code)
	}
	e.s.fails = newFailLimiter()
	tok, c = e.issue("/")
	w := e.verify(map[string]any{"token": tok, "nonce": fxSolve(t, c), "browser": fxReport(c)}, fxLang)
	if p := e.passClaims(w); p.T != "pow+browser" || p.D != 1 {
		t.Errorf("pass %+v", p)
	}
}

func TestBrowserRefusals(t *testing.T) {
	e := fxBrowserEnv(t, "browser", nil)
	for name, mod := range map[string]func(b *core.BrowserReport){
		"wrong layout": func(b *core.BrowserReport) { b.Layout[0] += 9 },
		"no layout":    func(b *core.BrowserReport) { b.Layout = nil },
		"webdriver":    func(b *core.BrowserReport) { b.WebDriver = true },
	} {
		tok, c := e.issue("/")
		b := fxReport(c)
		mod(b)
		if w := e.verify(map[string]any{"token": tok, "browser": b}, fxLang); w.Code != http.StatusForbidden || e.passCookie(w) != nil {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if n := ruleCount(e, "browser check: automated browser"); n != 1 {
		t.Errorf("refusal counted %d times under its reason", n)
	}
}

func TestBrowserCheckbox(t *testing.T) {
	for _, kind := range []string{"browser", "pow+browser"} {
		e := fxBrowserEnv(t, kind, nil)
		step := func() (string, core.ChallengeClaims) {
			tok, c := e.issue("/")
			b := fxReport(c)
			b.Patched = true
			body := map[string]any{"token": tok, "browser": b}
			if c.D > 0 {
				body["nonce"] = fxSolve(t, c)
			}
			w := e.verify(body, fxLang)
			var out struct {
				OK      bool
				Confirm struct{ Token string }
			}
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			if w.Code != http.StatusOK || out.OK || out.Confirm.Token == "" || e.passCookie(w) != nil {
				t.Fatalf("%s: want the checkbox, got %d %s", kind, w.Code, w.Body)
			}
			var next core.ChallengeClaims
			if err := e.s.state().chal.Verify(out.Confirm.Token, &next); err != nil {
				t.Fatal(err)
			}
			if !next.C || next.D != 2 {
				t.Fatalf("%s: step claims %+v", kind, next)
			}
			return out.Confirm.Token, next
		}
		tok, c := step()
		if w := e.verify(map[string]any{"token": tok, "nonce": fxSolve(t, c)}, fxLang); w.Code != http.StatusForbidden {
			t.Errorf("%s: scripted click: %d", kind, w.Code)
		}
		tok, c = step()
		if w := e.verify(map[string]any{"token": tok, "trusted": true}, fxLang); w.Code != http.StatusForbidden {
			t.Errorf("%s: checkbox without puzzle: %d", kind, w.Code)
		}
		body := map[string]any{"token": tok, "trusted": true, "nonce": fxSolve(t, c)}
		if p := e.passClaims(e.verify(body, fxLang)); p.T != kind {
			t.Errorf("%s: pass %+v", kind, p)
		}
		if w := e.verify(body, fxLang); w.Code != http.StatusForbidden {
			t.Errorf("%s: step used twice: %d", kind, w.Code)
		}
	}
}

func TestPassKindsPerPage(t *testing.T) {
	e := fxBrowserEnv(t, "pow", func(c *config.Config) {
		b := fxRule("browser", config.ActionChallenge, config.Match{Paths: []string{"/b/*"}})
		b.Challenge = "browser"
		both := fxRule("both", config.ActionChallenge, config.Match{Paths: []string{"/both/*"}})
		both.Challenge = "both"
		c.Rules = []config.Rule{b, both}
	})
	kind := func(k string, d int) *http.Cookie { return e.pass(func(p *core.PassClaims) { p.T, p.D = k, d }) }
	for _, c := range []struct {
		pass *http.Cookie
		open string
	}{
		{e.pass(nil), "/a"}, {kind("browser", 0), "/b/x"}, {kind("pow+browser", 1), "/a /b/x /both/x"},
	} {
		for _, path := range []string{"/a", "/b/x", "/both/x"} {
			want := strings.Contains(" "+c.open+" ", " "+path+" ")
			if got := e.proxied(e.get(path, c.pass)); got != want {
				t.Errorf("pass for %q on %s: %v", c.open, path, got)
			}
		}
	}
	// Someone with a puzzle pass is asked for both, so the new pass doesn't
	// cost them the old one.
	w := e.get("/b/x", kind("", 3))
	var c core.ChallengeClaims
	for _, tok := range fxTokenRe.FindAllString(w.Body.String(), -1) {
		_ = e.s.state().chal.Verify(tok, &c)
	}
	if c.T != "pow+browser" || c.D != 3 {
		t.Errorf("claims %+v", c)
	}
	// And a check from an old tab leaves a stronger pass alone.
	c = e.challengeClaims()
	w = e.verify(map[string]any{"token": e.signChallenge(c), "nonce": fxSolve(t, c)}, func(r *http.Request) { r.AddCookie(kind("pow+browser", 5)) })
	if w.Code != http.StatusOK || e.passCookie(w) != nil {
		t.Errorf("old tab: %d, cookie %v", w.Code, e.passCookie(w))
	}
}

func TestTokensWithoutKindArePoW(t *testing.T) {
	e := fxBrowserEnv(t, "pow", nil)
	c := e.challengeClaims()
	if p := e.passClaims(e.verify(map[string]any{"token": e.signChallenge(c), "nonce": fxSolve(t, c)})); !core.HasPoW(p.T) || core.HasBrowser(p.T) {
		t.Errorf("pass %+v", p)
	}
	for _, mod := range []func(c *core.ChallengeClaims){
		func(c *core.ChallengeClaims) { c.T = "future" },
		func(c *core.ChallengeClaims) { c.D = 0 },
		func(c *core.ChallengeClaims) { c.C = true },
	} {
		c := e.challengeClaims()
		mod(&c)
		if w := e.verify(map[string]any{"token": e.signChallenge(c), "nonce": "1", "trusted": true}); w.Code != http.StatusForbidden {
			t.Errorf("%+v accepted", c)
		}
	}
}

// A path that can be read two ways gets what both matching rules ask for.
func TestAmbiguousPathsCombineChecks(t *testing.T) {
	e := fxBrowserEnv(t, "pow", func(c *config.Config) {
		a := fxRule("easy", config.ActionChallenge, config.Match{Paths: []string{"/easy/*"}})
		b := fxRule("hard", config.ActionChallenge, config.Match{Paths: []string{"/hard/*"}})
		b.Challenge, b.Difficulty = "browser", 3
		a.Difficulty = 2
		c.Rules = []config.Rule{a, b}
	})
	for _, uri := range []string{"/easy/..%2fhard/x", "/hard/..%2feasy/x"} {
		r := fxReq(http.MethodGet, uri)
		if dc := e.s.decide(r, http.MethodGet, uri); dc.challenge != "pow+browser" || dc.difficulty != 3 {
			t.Errorf("%s: %s/%d", uri, dc.challenge, dc.difficulty)
		}
	}
}

// Behind a trusted proxy that doesn't pass on addresses, everyone shares one:
// its traffic says nothing about a single visitor.
func TestBusyAddresses(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		e := fxBrowserEnv(t, "browser", func(c *config.Config) {
			if proxy {
				c.Server.TrustedProxies = []string{fxIP}
			}
		})
		var tok string
		var c core.ChallengeClaims
		for range 31 {
			tok, c = e.issue("/")
		}
		w := e.verify(map[string]any{"token": tok, "browser": fxReport(c)}, fxLang)
		if got := e.passCookie(w) != nil; got != proxy {
			t.Errorf("trusted proxy %v: pass %v (%s)", proxy, got, w.Body)
		}
	}
}
