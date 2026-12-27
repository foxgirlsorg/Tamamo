package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestCrawlerLists(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv4Prefix":"198.51.100.0/24"},{"ipv6Prefix":"2001:db8::/48"}]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := NewCrawlers(dir, nil)
	edits := []ListEdit{{ID: "openai-gptbot", URL: srv.URL}}
	check := func(c *Crawlers, edits []ListEdit, ip string) Verdict {
		t.Helper()
		_, v, err := c.Check(context.Background(), edits, "Mozilla/5.0 GPTBot/1.2", netip.MustParseAddr(ip))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// Never fetched: nobody is turned away.
	if v := check(c, edits, "203.0.113.9"); v != Unverifiable {
		t.Fatalf("before fetching: %v", v)
	}
	// The other lists stay off the network in this test.
	for _, p := range ListPresets[1:] {
		edits = append(edits, ListEdit{ID: p.ID, Disabled: true})
	}
	c.Refresh(context.Background(), edits)
	for ip, want := range map[string]Verdict{"192.0.2.7": Verified, "::ffff:198.51.100.1": Verified, "2001:db8::1": Verified, "203.0.113.9": Fake} {
		if v := check(c, edits, ip); v != want {
			t.Fatalf("%s: %v, want %v", ip, v, want)
		}
	}
	// Edits: an added range passes, a removed one no longer does.
	edits[0].Add = []string{"203.0.113.0/24"}
	edits[0].Remove = []string{"192.0.2.0/24"}
	if check(c, edits, "203.0.113.9") != Verified || check(c, edits, "192.0.2.7") != Fake {
		t.Fatal("edits not applied")
	}
	// A failed fetch keeps the last good copy, also across a restart.
	fail = true
	c.Refresh(context.Background(), edits)
	if l := c.Lists(edits)[0]; l.Error == "" || len(l.Ranges) != 3 {
		t.Fatalf("after failure: %+v", l)
	}
	if v := check(NewCrawlers(dir, nil), edits, "198.51.100.1"); v != Verified {
		t.Fatalf("after restart: %v", v)
	}
	// A list of your own works from typed ranges alone.
	own := []ListEdit{{ID: "monitor", Name: "Monitor", Agents: []string{"mymonitor"}, Add: []string{"192.0.2.1/32"}}}
	name, v, _ := c.Check(context.Background(), own, "MyMonitor/1", netip.MustParseAddr("192.0.2.2"))
	if name != "Monitor" || v != Fake {
		t.Fatalf("own list: %q %v", name, v)
	}
}

func TestParseRange(t *testing.T) {
	for _, bad := range []string{"", "nope", "0.0.0.0/0", "10.0.0.0/4", "::/0", "198.51.100.5/24"} {
		if _, err := ParseRange(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := ParseRange("192.0.2.5"); err != nil || p.String() != "192.0.2.5/32" {
		t.Errorf("single address: %v %v", p, err)
	}
}
