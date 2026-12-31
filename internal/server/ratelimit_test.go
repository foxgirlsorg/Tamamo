package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/foxgirlsorg/tamamo/internal/config"
)

func TestRateLimitPathsAndBans(t *testing.T) {
	e := fxNew(t, func(c *config.Config) {
		c.Protection.DefaultAction = config.ActionAllow
		c.Protection.RateLimit = config.RateLimit{
			Enabled: true, Requests: 100, WindowSeconds: 60, Action: "block",
			Paths:      []config.PathLimit{{Path: "/login", Requests: 2, WindowSeconds: 60}},
			BanMinutes: 30, BanAfter: 3,
		}
	})
	now := time.Now()
	e.s.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if w := e.get("/login"); !e.proxied(w) {
			t.Fatalf("login %d: %d", i+1, w.Code)
		}
	}
	for i := 0; i < 2; i++ {
		if w := e.get("/login"); w.Code != http.StatusForbidden {
			t.Fatalf("login over the limit: %d", w.Code)
		}
	}
	if w := e.get("/"); !e.proxied(w) {
		t.Fatalf("other paths before the ban: %d", w.Code)
	}
	e.get("/login") // third refusal
	now = now.Add(10 * time.Minute)
	if w := e.get("/"); w.Code != http.StatusForbidden {
		t.Errorf("banned client: %d", w.Code)
	}
	now = now.Add(30 * time.Minute)
	if w := e.get("/"); !e.proxied(w) {
		t.Errorf("after the ban: %d", w.Code)
	}
}

func TestRuleLimit(t *testing.T) {
	e := fxNew(t, func(c *config.Config) {
		c.Protection.DefaultAction = config.ActionAllow
		c.Rules = []config.Rule{{
			Name: "feed", Enabled: true, Action: config.ActionAllow,
			Match: config.Match{Paths: []string{"/feed"}},
			Limit: config.RuleLimit{Requests: 2},
		}}
	})
	for i := 0; i < 2; i++ {
		if w := e.get("/feed"); !e.proxied(w) {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	if w := e.get("/feed"); w.Code != http.StatusForbidden {
		t.Errorf("over the rule's limit: %d", w.Code)
	}
	// Other paths are not limited, and the count survives a config change.
	if w := e.get("/"); !e.proxied(w) {
		t.Errorf("another path: %d", w.Code)
	}
	if err := e.s.mgr.Update(func(c *config.Config) error { c.Protection.Difficulty = 2; return nil }); err != nil {
		t.Fatal(err)
	}
	if w := e.get("/feed"); w.Code != http.StatusForbidden {
		t.Errorf("an unrelated config change reset the count: %d", w.Code)
	}
	b, err := config.MarshalRulesYAML(e.s.mgr.Get())
	if err != nil {
		t.Fatal(err)
	}
	c := e.s.mgr.Get().Clone()
	c.Rules = nil
	if err := config.ApplyRulesYAML(c, b); err != nil {
		t.Fatal(err)
	}
	if got := c.Rules[0].Limit; got != (config.RuleLimit{Requests: 2, WindowSeconds: 60}) {
		t.Errorf("limit after a rules file round trip: %+v", got)
	}
}
