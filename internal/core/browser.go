package core

import (
	"crypto/sha256"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// The browser check asks the page's script two things:
//
//   - to lay out a small invisible box (LayoutTask) and measure it. The sizes
//     differ for every challenge, and only something that does CSS layout
//     gets them right without extra work;
//   - to report a few facts about the browser (BrowserReport) that
//     automation tools leave behind or fail to fake consistently.
//
// Everything in the report comes from the client, so a determined bot can
// send whatever it likes. The check raises the effort; it is no proof.

// LayoutTask describes the box: a flex row of growing columns, and a
// wrapping row of fixed tiles below it. All sizes are CSS pixels. There are no
// borders: browsers round those to whole screen pixels, which depends on the
// zoom level.
type LayoutTask struct {
	Width   int   `json:"width"`   // border-box width of the row
	Padding int   `json:"padding"` // left and right
	Gap     int   `json:"gap"`
	Grow    []int `json:"grow"`  // flex-grow of each column
	Wrap    int   `json:"wrap"`  // width of the wrapping row
	Tiles   int   `json:"tiles"` // number of tiles in it
	TileW   int   `json:"tile_w"`
	TileH   int   `json:"tile_h"`
}

// NewLayoutTask derives the task from a challenge's random string, so the
// server doesn't have to remember it.
func NewLayoutTask(random string) LayoutTask {
	h := sha256.Sum256([]byte("layout:" + random))
	pick := func(i, lo, hi int) int { // two bytes per value
		return lo + (int(h[2*i])<<8|int(h[2*i+1]))%(hi-lo+1)
	}
	t := LayoutTask{
		Width: pick(0, 420, 900), Padding: pick(1, 3, 30), Gap: pick(3, 2, 20),
		Tiles: pick(4, 7, 40), TileW: pick(5, 23, 90), TileH: pick(6, 5, 40),
	}
	for i := range pick(7, 3, 5) {
		t.Grow = append(t.Grow, pick(8+i, 1, 9))
	}
	// Leave room at the end of each tile row, so rounding can't change how
	// many fit.
	t.Wrap = pick(13, 3, 8)*t.TileW + pick(14, 5, t.TileW-5)
	return t
}

// Answer is what a browser measures: the width of each column, the left edge
// of the last one within the row and the height of the wrapping row.
func (t LayoutTask) Answer() []float64 {
	sum := 0
	for _, g := range t.Grow {
		sum += g
	}
	n := len(t.Grow)
	free := float64(t.Width - 2*t.Padding - t.Gap*(n-1))
	out := make([]float64, 0, n+2)
	left := float64(t.Padding)
	for i, g := range t.Grow {
		w := free * float64(g) / float64(sum)
		out = append(out, w)
		if i < n-1 {
			left += w + float64(t.Gap)
		}
	}
	perRow := t.Wrap / t.TileW
	rows := (t.Tiles + perRow - 1) / perRow
	return append(out, left, float64(rows*t.TileH))
}

// Check reports whether got is the answer, allowing for some rounding.
func (t LayoutTask) Check(got []float64) bool {
	want := t.Answer()
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if math.IsNaN(got[i]) || math.Abs(got[i]-want[i]) > 1.5 {
			return false
		}
	}
	return true
}

// BrowserReport is what the page's script says about the browser. It is
// scored and thrown away, never stored.
type BrowserReport struct {
	Layout    []float64 `json:"layout"`
	UserAgent string    `json:"user_agent"`
	Language  string    `json:"language"`
	// WebDriver is navigator.webdriver, in the page or in a worker.
	WebDriver bool `json:"webdriver"`
	// Patched: navigator has properties of its own, which means a script
	// replaced the browser's.
	Patched bool `json:"patched"`
	// NoWindow: the browser window has no outer size.
	NoWindow bool `json:"no_window"`
	// Worker is what a Web Worker sees; nil when workers are blocked.
	Worker *WorkerReport `json:"worker"`
}

// WorkerReport is the worker's half of a BrowserReport.
type WorkerReport struct {
	UserAgent string `json:"user_agent"`
	Language  string `json:"language"`
}

// BrowserRequest is what the server itself knows about the visitor.
type BrowserRequest struct {
	UserAgent      string
	AcceptLanguage string
	SecFetchSite   string
	SecCHUA        string
	HTTPS          bool // browsers send Sec-* headers only over HTTPS
	Failures       int  // failed checks from this network this minute
	Challenges     int  // checking pages shown to this network this minute
}

// Verdicts of ScoreBrowser.
const (
	BrowserPass    = "pass"
	BrowserConfirm = "confirm" // ask the visitor to tick the box
	BrowserRefuse  = "refuse"
)

const (
	browserConfirmAt = 40
	busyFailures     = 3
	busyChallenges   = 30
)

var (
	chromeUA  = regexp.MustCompile(`\bChrome/(\d+)`)
	firefoxUA = regexp.MustCompile(`\bFirefox/(\d+)`)
)

func uaVersion(re *regexp.Regexp, ua string) int {
	if m := re.FindStringSubmatch(ua); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// ScoreBrowser judges a report. Only a browser that says itself that it is
// automated is refused. Everything else can have an innocent reason (a
// privacy extension, a busy office network), so it adds up to a checkbox at
// most. reason names the signs found, for the statistics.
//
// The layout answer isn't looked at here: see LayoutTask.Check.
func ScoreBrowser(b BrowserReport, r BrowserRequest) (verdict, reason string) {
	if b.WebDriver {
		return BrowserRefuse, "automated browser"
	}
	if strings.Contains(r.UserAgent+b.UserAgent+r.SecCHUA, "HeadlessChrome") {
		return BrowserRefuse, "headless browser"
	}
	score := 0
	var signs []string
	add := func(cond bool, points int, sign string) {
		if cond {
			score += points
			signs = append(signs, sign)
		}
	}
	add(b.UserAgent != r.UserAgent, 40, "user agent mismatch")
	add(b.Patched, 40, "patched navigator")
	if b.Worker == nil {
		add(true, 10, "no worker")
	} else {
		add(b.Worker.UserAgent != b.UserAgent, 40, "worker mismatch")
		add(b.Worker.Language != b.Language, 20, "worker language mismatch")
	}
	mobile := strings.Contains(r.UserAgent, "Mobile") || strings.Contains(r.UserAgent, "Android")
	add(b.NoWindow && !mobile, 30, "no window")
	add(r.AcceptLanguage == "", 30, "no language header")
	if r.HTTPS {
		chrome := uaVersion(chromeUA, r.UserAgent)
		add(r.SecFetchSite == "" && (chrome >= 80 || uaVersion(firefoxUA, r.UserAgent) >= 90), 40, "missing browser headers")
		add(r.SecCHUA == "" && chrome >= 90 && !strings.Contains(r.UserAgent, "; wv)"), 20, "missing client hints")
	}
	add(r.Failures >= busyFailures, 40, "many failures")
	add(r.Challenges > busyChallenges, 40, "many checks")
	if score >= browserConfirmAt {
		return BrowserConfirm, strings.Join(signs, ", ")
	}
	return BrowserPass, ""
}
