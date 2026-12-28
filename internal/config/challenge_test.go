package config

import (
	"strings"
	"testing"
)

func TestRuleChallenge(t *testing.T) {
	for in, want := range map[string]string{
		"challenge: browser": "browser", "challenge: both": "pow+browser", "challenge: browser+pow": "pow+browser",
		"challenge: {type: browser, difficulty: 3}": "browser", "challenge: {difficulty: 3, algorithm: fast}": "", "note: x": "",
	} {
		cfg := Defaults()
		if err := ApplyRulesYAML(cfg, []byte("rules:\n  - name: a\n    action: challenge\n    "+in+"\n")); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		r := cfg.Rules[0]
		if r.Challenge != want {
			t.Errorf("%s: %q, want %q", in, r.Challenge, want)
		}
		// Writing it and reading it back keeps it.
		var out strings.Builder
		for i, n := 0, ruleNode(&r); i < len(n.Content); i += 2 {
			out.WriteString(n.Content[i].Value + "=" + n.Content[i+1].Value + ";")
		}
		if got := strings.Contains(out.String(), "challenge="+want+";"); got != (want != "") {
			t.Errorf("%s: written as %s", in, out.String())
		}
	}
	err := ApplyRulesYAML(Defaults(), []byte("rules:\n  - name: a\n    action: challenge\n    challenge: captcha\n"))
	if err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Errorf("unknown challenge: %v", err)
	}
}

func TestProtectionChallenge(t *testing.T) {
	p := Defaults().Protection
	p.Challenge = ""
	if err := validateProtection(&p); err != nil || p.Challenge != "pow" {
		t.Errorf("empty: %q %v", p.Challenge, err)
	}
	p.Challenge = "captcha"
	if validateProtection(&p) == nil {
		t.Error("unknown challenge accepted")
	}
}

func TestSiteChallenge(t *testing.T) {
	c, err := ParseConfigYAML([]byte(`protection: {challenge: browser}
sites:
  - {name: Inherits, hosts: [a.example.com], protection: {difficulty: 5}}
  - {name: Own, hosts: [b.example.com], protection: {challenge: both}}
`))
	if err != nil {
		t.Fatal(err)
	}
	c, _ = roundTrip(t, mustValid(t, c))
	if a, b := c.Sites[0].Protection, c.Sites[1].Protection; a.Challenge != "browser" || a.Difficulty != 5 || b.Challenge != "pow+browser" {
		t.Errorf("inherits %q/%d, own %q", a.Challenge, a.Difficulty, b.Challenge)
	}
}
