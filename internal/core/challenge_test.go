package core

import "testing"

func TestParseChallenge(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "pow": ChallengePoW, " Browser ": ChallengeBrowser, "both": ChallengeBoth,
		"pow+browser": ChallengeBoth, "browser + pow": ChallengeBoth, "browser+browser": ChallengeBrowser,
	} {
		if got, ok := ParseChallenge(in); !ok || got != want {
			t.Errorf("ParseChallenge(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"x", "pow+", "+", "pow+x", "pow browser"} {
		if got, ok := ParseChallenge(in); ok {
			t.Errorf("ParseChallenge(%q) = %q, want an error", in, got)
		}
	}
}

func TestPassSatisfies(t *testing.T) {
	for _, c := range []struct {
		pass      string
		d         int
		challenge string
		need      int
		want      bool
	}{
		{"", 4, "pow", 4, true}, // from before there were kinds
		{"", 4, "pow", 5, false},
		{"", 8, "browser", 4, false},
		{"", 8, "pow+browser", 4, false},
		{"browser", 0, "browser", 4, true},
		{"browser", 0, "pow", 1, false},
		{"browser", 0, "pow+browser", 1, false},
		{"pow+browser", 4, "pow", 4, true},
		{"pow+browser", 4, "browser", 8, true},
		{"pow+browser", 4, "pow+browser", 5, false},
		{"future", 8, "pow", 1, false},
		{"pow+browser", 8, "future", 1, false},
	} {
		if got := (PassClaims{T: c.pass, D: c.d}).Satisfies(c.challenge, c.need); got != c.want {
			t.Errorf("%q/%d satisfies %q/%d = %v, want %v", c.pass, c.d, c.challenge, c.need, got, c.want)
		}
	}
}

func TestLayoutTask(t *testing.T) {
	for range 5000 {
		task := NewLayoutTask(NewRandom())
		a := task.Answer()
		if !task.Check(a) {
			t.Fatalf("own answer refused: %+v", task)
		}
		for _, v := range a {
			if v < 5 {
				t.Fatalf("a size is too small to mean anything: %+v %v", task, a)
			}
		}
		// The tile rows must not hinge on rounding.
		if r := task.Wrap % task.TileW; r < 5 || r > task.TileW-5 {
			t.Fatalf("tight tile row: %+v", task)
		}
		if task.Check(make([]float64, len(a))) || task.Check(nil) || task.Check(append(a, 1)) {
			t.Fatalf("wrong answer accepted: %+v", task)
		}
	}
}

func TestScoreBrowser(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	for name, c := range map[string]struct {
		mod  func(b *BrowserReport, r *BrowserRequest)
		want string
	}{
		"clean":            {func(b *BrowserReport, r *BrowserRequest) {}, BrowserPass},
		"plain http":       {func(b *BrowserReport, r *BrowserRequest) { r.HTTPS, r.SecCHUA, r.SecFetchSite = false, "", "" }, BrowserPass},
		"workers blocked":  {func(b *BrowserReport, r *BrowserRequest) { b.Worker = nil }, BrowserPass},
		"webdriver":        {func(b *BrowserReport, r *BrowserRequest) { b.WebDriver = true }, BrowserRefuse},
		"headless":         {func(b *BrowserReport, r *BrowserRequest) { r.SecCHUA = `"HeadlessChrome";v="140"` }, BrowserRefuse},
		"other user agent": {func(b *BrowserReport, r *BrowserRequest) { b.UserAgent = "x" }, BrowserConfirm},
		"worker disagrees": {func(b *BrowserReport, r *BrowserRequest) { b.Worker.UserAgent = "x" }, BrowserConfirm},
		"patched":          {func(b *BrowserReport, r *BrowserRequest) { b.Patched = true }, BrowserConfirm},
		"no sec-fetch":     {func(b *BrowserReport, r *BrowserRequest) { r.SecFetchSite = "" }, BrowserConfirm},
		"no hints only":    {func(b *BrowserReport, r *BrowserRequest) { r.SecCHUA = "" }, BrowserPass},
		"many failures":    {func(b *BrowserReport, r *BrowserRequest) { r.Failures = 3 }, BrowserConfirm},
		"many checks":      {func(b *BrowserReport, r *BrowserRequest) { r.Challenges = 31 }, BrowserConfirm},
		"every soft sign": {func(b *BrowserReport, r *BrowserRequest) {
			*b = BrowserReport{Patched: true, NoWindow: true}
			*r = BrowserRequest{UserAgent: ua, HTTPS: true, Failures: 99, Challenges: 99}
		}, BrowserConfirm},
	} {
		b := BrowserReport{UserAgent: ua, Language: "en", Worker: &WorkerReport{UserAgent: ua, Language: "en"}}
		r := BrowserRequest{UserAgent: ua, AcceptLanguage: "en", SecFetchSite: "same-origin", SecCHUA: `"Chromium";v="140"`, HTTPS: true}
		c.mod(&b, &r)
		if got, why := ScoreBrowser(b, r); got != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got, why, c.want)
		}
	}
}
