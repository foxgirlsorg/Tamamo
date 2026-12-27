package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Crawler verification by published address lists. Operators such as OpenAI
// publish the ranges their crawlers connect from; a visitor whose user agent
// names such a crawler but comes from anywhere else is not that crawler.

// ListEdit is what the admin changed about one list. Only edits are kept in
// tamamo.yaml: the fetched ranges are runtime data, so fetching again never
// undoes them. An entry whose ID is not a preset is a list of your own.
type ListEdit struct {
	ID       string   `json:"id" yaml:"id"`
	Name     string   `json:"name,omitempty" yaml:"name,omitempty"`     // own lists
	Agents   []string `json:"agents,omitempty" yaml:"agents,omitempty"` // own lists
	URL      string   `json:"url,omitempty" yaml:"url,omitempty"`       // empty: the preset's
	Disabled bool     `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Add      []string `json:"add,omitempty" yaml:"add,omitempty"`
	Remove   []string `json:"remove,omitempty" yaml:"remove,omitempty"`
}

// ListPreset is a list an operator publishes itself.
type ListPreset struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Name     string   `json:"name"`
	URL      string   `json:"url"`
	Agents   []string `json:"agents"` // lowercase fragments of the user agent
}

// ListPresets are the built-in lists.
var ListPresets = []ListPreset{
	{"openai-gptbot", "OpenAI", "GPTBot", "https://openai.com/gptbot.json", []string{"gptbot"}},
	{"openai-searchbot", "OpenAI", "OAI-SearchBot", "https://openai.com/searchbot.json", []string{"oai-searchbot"}},
	{"openai-chatgpt-user", "OpenAI", "ChatGPT-User", "https://openai.com/chatgpt-user.json", []string{"chatgpt-user"}},
	{"anthropic", "Anthropic", "Claude crawlers", "https://claude.com/crawling/bots.json", []string{"claudebot", "claude-user", "claude-searchbot"}},
	{"perplexity-bot", "Perplexity", "PerplexityBot", "https://www.perplexity.ai/perplexitybot.json", []string{"perplexitybot"}},
	{"perplexity-user", "Perplexity", "Perplexity-User", "https://www.perplexity.ai/perplexity-user.json", []string{"perplexity-user"}},
	{"google-common", "Google", "Common crawlers", "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
		[]string{"googlebot", "googleother", "storebot-google", "google-inspectiontool"}},
	{"google-special", "Google", "Special-case crawlers", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
		[]string{"adsbot-google", "mediapartners-google"}},
	{"bing", "Microsoft", "Bingbot", "https://www.bing.com/toolbox/bingbot.json", []string{"bingbot"}},
	{"apple", "Apple", "Applebot", "https://search.developer.apple.com/applebot.json", []string{"applebot"}},
}

// PresetByID returns the built-in list called id.
func PresetByID(id string) (ListPreset, bool) {
	for _, p := range ListPresets {
		if p.ID == id {
			return p, true
		}
	}
	return ListPreset{}, false
}

// ParseRange reads an address or CIDR range typed or published for a list.
// Ranges covering large parts of the internet are refused.
func ParseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	}
	if m := p.Masked(); m != p {
		return netip.Prefix{}, fmt.Errorf("%s does not start on a range boundary (did you mean %s?)", p, m)
	}
	if min := map[bool]int{true: 8, false: 16}[p.Addr().Is4()]; p.Bits() < min {
		return netip.Prefix{}, fmt.Errorf("%s is too wide (at least /%d)", p, min)
	}
	return p, nil
}

// Verdict says what the lists know about a visitor.
type Verdict int

const (
	// Unverifiable: the user agent names no crawler that can be checked.
	Unverifiable Verdict = iota
	// Verified: the address belongs to the crawler named.
	Verified
	// Fake: the address does not belong to the crawler named.
	Fake
)

func (v Verdict) String() string { return [...]string{"unverifiable", "verified", "fake"}[v] }

// Limits for fetching.
const (
	listMaxBytes    = 2 << 20
	listMaxRanges   = 20000
	listMaxAge      = 24 * time.Hour
	listRetryAfter  = time.Hour
	listFetchPeriod = 10 * time.Minute
)

type fetchedList struct {
	URL       string    `json:"url"`
	Ranges    []string  `json:"ranges"`
	FetchedAt time.Time `json:"fetched_at"`
	Error     string    `json:"error,omitempty"`
	ErrorAt   time.Time `json:"error_at,omitzero"`
	prefixes  []netip.Prefix
}

// Crawlers keeps the fetched lists and checks visitors against them.
type Crawlers struct {
	dir    string // "" keeps nothing on disk
	bots   *BotVerifier
	client *http.Client
	now    func() time.Time
	kick   chan struct{}

	mu      sync.RWMutex
	fetched map[string]*fetchedList
	edits   []ListEdit
	needed  bool
}

// NewCrawlers loads the lists kept under dataDir.
func NewCrawlers(dataDir string, bots *BotVerifier) *Crawlers {
	c := &Crawlers{
		bots:    bots,
		client:  &http.Client{Timeout: 15 * time.Second},
		now:     time.Now,
		kick:    make(chan struct{}, 1),
		fetched: map[string]*fetchedList{},
	}
	if dataDir == "" {
		return c
	}
	c.dir = filepath.Join(dataDir, "crawlers")
	files, _ := filepath.Glob(filepath.Join(c.dir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		l := &fetchedList{}
		if json.Unmarshal(b, l) != nil {
			continue
		}
		l.prefixes = prefixesOf(l.Ranges)
		c.fetched[strings.TrimSuffix(filepath.Base(f), ".json")] = l
	}
	return c
}

func prefixesOf(ranges []string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if p, err := ParseRange(r); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Configure takes the edits of the current settings. needed says whether any
// rule asks for verification: nothing is fetched otherwise.
func (c *Crawlers) Configure(edits []ListEdit, needed bool) {
	c.mu.Lock()
	c.edits, c.needed = slices.Clone(edits), needed
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// CrawlerList is one list with the edits applied.
type CrawlerList struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Name     string   `json:"name"`
	Agents   []string `json:"agents"`
	URL      string   `json:"url"`
	Preset   bool     `json:"preset"`
	Disabled bool     `json:"disabled"`
	Add      []string `json:"add"`
	Remove   []string `json:"remove"`
	// Ranges are the ones last fetched, before the edits.
	Ranges    []string   `json:"ranges"`
	FetchedAt *time.Time `json:"fetched_at"`
	Error     string     `json:"error"`
	ErrorAt   *time.Time `json:"error_at"`
}

func resolve(edits []ListEdit) []CrawlerList {
	byID := map[string]ListEdit{}
	for _, e := range edits {
		byID[e.ID] = e
	}
	var out []CrawlerList
	add := func(l CrawlerList, e ListEdit) {
		if e.URL != "" {
			l.URL = e.URL
		}
		l.Disabled = e.Disabled
		l.Add = append([]string{}, e.Add...)
		l.Remove = append([]string{}, e.Remove...)
		out = append(out, l)
	}
	for _, p := range ListPresets {
		add(CrawlerList{ID: p.ID, Provider: p.Provider, Name: p.Name, URL: p.URL, Agents: p.Agents, Preset: true}, byID[p.ID])
	}
	for _, e := range edits {
		if _, ok := PresetByID(e.ID); ok {
			continue
		}
		agents := make([]string, 0, len(e.Agents))
		for _, a := range e.Agents {
			agents = append(agents, strings.ToLower(a))
		}
		add(CrawlerList{ID: e.ID, Name: e.Name, Agents: agents}, e)
	}
	return out
}

// current returns the fetched data of l, or nil when there is none for its
// present URL. Callers hold c.mu.
func (c *Crawlers) current(l *CrawlerList) *fetchedList {
	if f := c.fetched[l.ID]; f != nil && f.URL == l.URL {
		return f
	}
	return nil
}

// Lists returns every list under edits with what was fetched for it.
func (c *Crawlers) Lists(edits []ListEdit) []CrawlerList {
	out := resolve(edits)
	c.mu.RLock()
	defer c.mu.RUnlock()
	for i := range out {
		l := &out[i]
		l.Ranges = []string{}
		f := c.current(l)
		if f == nil {
			continue
		}
		l.Ranges = append(l.Ranges, f.Ranges...)
		if !f.FetchedAt.IsZero() {
			t := f.FetchedAt
			l.FetchedAt = &t
		}
		if f.Error != "" {
			t := f.ErrorAt
			l.Error, l.ErrorAt = f.Error, &t
		}
	}
	return out
}

// contains reports whether ip is in l, and whether l has enough to judge. A
// list with a URL can't judge before it was fetched once: it would turn the
// real crawler away.
func (c *Crawlers) contains(l *CrawlerList, ip netip.Addr) (in, usable bool) {
	added := prefixesOf(l.Add)
	if l.URL == "" {
		usable = len(added) > 0
	}
	c.mu.RLock()
	f := c.current(l)
	var published []netip.Prefix
	if f != nil && len(f.prefixes) > 0 {
		published, usable = f.prefixes, true
	}
	c.mu.RUnlock()
	if !usable {
		return false, false
	}
	for _, p := range added {
		if p.Contains(ip) {
			return true, true
		}
	}
	var removed map[netip.Prefix]bool
	if len(l.Remove) > 0 {
		removed = map[netip.Prefix]bool{}
		for _, p := range prefixesOf(l.Remove) {
			removed[p] = true
		}
	}
	for _, p := range published {
		if !removed[p] && p.Contains(ip) {
			return true, true
		}
	}
	return false, true
}

// Check reports whether a visitor is the crawler its user agent names, by the
// address lists under edits, else by reverse DNS. An error means DNS could not
// answer in time. Bots named in dnsOff are not looked up.
func (c *Crawlers) Check(ctx context.Context, edits []ListEdit, userAgent string, ip netip.Addr, dnsOff ...string) (name string, v Verdict, err error) {
	ua := strings.ToLower(userAgent)
	ip = ip.Unmap()
	judged := false
	for _, l := range resolve(edits) {
		if l.Disabled || !slices.ContainsFunc(l.Agents, func(a string) bool { return a != "" && strings.Contains(ua, a) }) {
			continue
		}
		// AdIdxBot's user agent links to bingbot.htm, but Bingbot's list
		// does not cover it: reverse DNS judges it.
		if l.ID == "bing" && strings.Contains(ua, "adidxbot") {
			continue
		}
		in, usable := c.contains(&l, ip)
		if !usable {
			continue
		}
		if in {
			return l.Name, Verified, nil
		}
		judged, name = true, l.Name
	}
	if judged {
		return name, Fake, nil
	}
	bot, claimed := ClaimedBot(userAgent)
	if !claimed || c.bots == nil || slices.Contains(dnsOff, bot) {
		return "", Unverifiable, nil
	}
	ok, err := c.bots.Verify(ctx, bot, ip)
	if err != nil {
		return bot, Unverifiable, err
	}
	if ok {
		return bot, Verified, nil
	}
	return bot, Fake, nil
}

// Run fetches the lists in use once a day until ctx is done.
func (c *Crawlers) Run(ctx context.Context) {
	t := time.NewTicker(listFetchPeriod)
	defer t.Stop()
	for {
		c.mu.RLock()
		needed, edits := c.needed, c.edits
		c.mu.RUnlock()
		if needed {
			c.fetchAll(ctx, edits, false)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.kick:
		}
	}
}

// Refresh fetches every list under edits now.
func (c *Crawlers) Refresh(ctx context.Context, edits []ListEdit) { c.fetchAll(ctx, edits, true) }

func (c *Crawlers) fetchAll(ctx context.Context, edits []ListEdit, force bool) {
	var wg sync.WaitGroup
	for _, l := range resolve(edits) {
		if l.Disabled || l.URL == "" {
			continue
		}
		c.mu.RLock()
		f := c.current(&l)
		now := c.now()
		due := f == nil ||
			(f.Error == "" && now.Sub(f.FetchedAt) >= listMaxAge) ||
			(f.Error != "" && now.Sub(f.ErrorAt) >= listRetryAfter)
		c.mu.RUnlock()
		if !due && !force {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.fetch(ctx, l.ID, l.URL)
		}()
	}
	wg.Wait()
}

// fetch downloads one list. On failure the last good copy is kept.
func (c *Crawlers) fetch(ctx context.Context, id, from string) {
	ranges, err := c.download(ctx, from)
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	next := &fetchedList{URL: from}
	if old := c.fetched[id]; old != nil && old.URL == from {
		*next = *old
	}
	if err != nil {
		next.Error, next.ErrorAt = err.Error(), c.now()
		slog.Warn("crawler list: fetch failed", "list", id, "url", from, "err", err)
	} else {
		next.Ranges, next.FetchedAt, next.Error, next.ErrorAt = ranges, c.now(), "", time.Time{}
		next.prefixes = prefixesOf(ranges)
	}
	c.fetched[id] = next
	c.mu.Unlock()
	if c.dir == "" {
		return
	}
	b, err := json.Marshal(next)
	if err == nil {
		if err = os.MkdirAll(c.dir, 0o750); err == nil {
			err = os.WriteFile(filepath.Join(c.dir, id+".json"), b, 0o640)
		}
	}
	if err != nil {
		slog.Warn("crawler list: could not keep a copy", "list", id, "err", err)
	}
}

// ValidListURL accepts https addresses (http only for this machine).
func ValidListURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not a web address", s)
	}
	h := u.Hostname()
	if u.Scheme == "https" || u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1") {
		return nil
	}
	return errors.New("the list address must start with https://")
}

func (c *Crawlers) download(ctx context.Context, from string) ([]string, error) {
	if err := ValidListURL(from); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Tamamo")
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, listMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > listMaxBytes {
		return nil, errors.New("the list is too large")
	}
	return parseList(b)
}

// parseList reads the {"prefixes":[{"ipv4Prefix":...}]} format the operators
// publish, or plain text with one range per line.
func parseList(b []byte) ([]string, error) {
	var doc struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	var raw []string
	if json.Unmarshal(b, &doc) == nil {
		for _, p := range doc.Prefixes {
			raw = append(raw, p.V4, p.V6)
		}
	} else {
		for _, line := range strings.Split(string(b), "\n") {
			line, _, _ = strings.Cut(line, "#")
			raw = append(raw, line)
		}
	}
	out := []string{}
	for _, s := range raw {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		// Published ranges may carry host bits; take the whole range.
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.Masked().String()
		}
		p, err := ParseRange(s)
		if err != nil {
			continue
		}
		out = append(out, p.String())
		if len(out) > listMaxRanges {
			return nil, errors.New("the list has too many ranges")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no address ranges found in the list")
	}
	return out, nil
}
