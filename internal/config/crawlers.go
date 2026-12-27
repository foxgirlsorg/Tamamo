package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/foxgirlsorg/tamamo/internal/checks"
)

// Crawlers says how rules with "verify: true" check that a crawler is who its
// user agent says. Which lists exist is built in; this holds your changes.
type Crawlers struct {
	// Action is what a fake crawler gets: "block" or "challenge".
	Action string            `json:"action" yaml:"action"`
	Lists  []checks.ListEdit `json:"lists" yaml:"lists"`
	// What a user agent on a verifying rule gets when nothing can check it:
	// allow (the default) or challenge.
	Unlisted string `json:"unlisted" yaml:"unlisted"`
	// Crawlers (by name) that reverse DNS is not asked about.
	DNSOff []string `json:"dns_off" yaml:"dns_off"`
}

// NeedsCrawlers reports whether any enabled rule asks for verification.
func (c *Config) NeedsCrawlers() bool {
	needs := func(rules []Rule) bool {
		return slices.ContainsFunc(rules, func(r Rule) bool { return r.Enabled && r.Verify })
	}
	return needs(c.Rules) || slices.ContainsFunc(c.Sites, func(s Site) bool { return s.OwnRules && needs(s.Rules) })
}

func validateCrawlers(c *Crawlers) error {
	c.Action = strings.ToLower(strings.TrimSpace(c.Action))
	if c.Action == "" {
		c.Action = ActionBlock
	}
	if !oneOf(c.Action, ActionBlock, ActionChallenge) {
		return errors.New("crawlers.action must be block or challenge")
	}
	c.Unlisted = strings.ToLower(strings.TrimSpace(c.Unlisted))
	if c.Unlisted == "" {
		c.Unlisted = ActionAllow
	}
	if !oneOf(c.Unlisted, ActionAllow, ActionChallenge) {
		return errors.New("crawlers.unlisted must be allow or challenge")
	}
	if c.DNSOff == nil {
		c.DNSOff = []string{}
	}
	if len(c.DNSOff) > 100 {
		return errors.New("too many entries in crawlers.dns_off")
	}
	if len(c.Lists) > 100 {
		return errors.New("too many crawler lists (at most 100)")
	}
	lists := []checks.ListEdit{}
	seen := map[string]bool{}
	for _, l := range c.Lists {
		l.ID = strings.TrimSpace(l.ID)
		l.Name = strings.TrimSpace(l.Name)
		l.URL = strings.TrimSpace(l.URL)
		preset, isPreset := checks.PresetByID(l.ID)
		label := l.ID
		if isPreset {
			label, l.Name, l.Agents = preset.Name, "", nil
			if l.URL == preset.URL {
				l.URL = ""
			}
		} else {
			if l.Name == "" {
				return errors.New("a crawler list of your own needs a name")
			}
			label = l.Name
			if l.ID != SlugID(l.ID, "list") || len(l.ID) > 64 {
				l.ID = SlugID(l.Name, "list")
				if _, taken := checks.PresetByID(l.ID); taken {
					l.ID += "-custom"
				}
			}
			agents := []string{}
			for _, a := range l.Agents {
				if a = strings.ToLower(strings.TrimSpace(a)); a != "" && !slices.Contains(agents, a) {
					agents = append(agents, a)
				}
			}
			if len(agents) == 0 {
				return fmt.Errorf("crawler list %q needs at least one user agent", label)
			}
			l.Agents = agents
		}
		if seen[l.ID] {
			return fmt.Errorf("crawler list %q is listed twice", label)
		}
		seen[l.ID] = true
		if l.URL != "" {
			if _, err := url.Parse(l.URL); err != nil {
				return fmt.Errorf("crawler list %q: %v", label, err)
			}
			if err := checks.ValidListURL(l.URL); err != nil {
				return fmt.Errorf("crawler list %q: %v", label, err)
			}
		}
		for _, ranges := range []*[]string{&l.Add, &l.Remove} {
			out := []string{}
			for _, s := range *ranges {
				if strings.TrimSpace(s) == "" {
					continue
				}
				p, err := checks.ParseRange(s)
				if err != nil {
					return fmt.Errorf("crawler list %q: %v", label, err)
				}
				if v := p.String(); !slices.Contains(out, v) {
					out = append(out, v)
				}
			}
			if len(out) > 2000 {
				return fmt.Errorf("crawler list %q: too many ranges (at most 2000)", label)
			}
			*ranges = out
		}
		if !isPreset && l.URL == "" && len(l.Add) == 0 {
			return fmt.Errorf("crawler list %q needs a list address or at least one range", label)
		}
		lists = append(lists, l)
	}
	c.Lists = lists
	return nil
}
