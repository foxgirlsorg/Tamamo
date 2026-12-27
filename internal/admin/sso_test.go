package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/foxgirlsorg/tamamo/internal/config"
)

var onePixel, _ = base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhWpUiwAAAABJRU5ErkJggg==")

// fakeIdP answers discovery, the token exchange and the picture.
type fakeIdP struct {
	*httptest.Server
	nonce, challenge, email string
	verified                bool
}

func newIdP() *fakeIdP {
	p := &fakeIdP{email: "Admin@Example.com", verified: true}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token"})
		case "/token":
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge || r.FormValue("client_secret") != "s3cret" {
				w.WriteHeader(400)
				return
			}
			claims, _ := json.Marshal(map[string]any{"iss": p.URL, "aud": "tamamo", "exp": time.Now().Add(time.Minute).Unix(),
				"nonce": p.nonce, "sub": "1", "email": p.email, "email_verified": p.verified, "name": "Ada", "picture": p.URL + "/pic"})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "x." + base64.RawURLEncoding.EncodeToString(claims) + ".y"})
		case "/pic":
			_, _ = w.Write(onePixel)
		}
	}))
	return p
}

// signIn runs the flow and returns where the callback sends the browser.
func signIn(e *env, p *fakeIdP, state string) (string, *http.Cookie) {
	e.t.Helper()
	get := func(path string, cookies ...*http.Cookie) *http.Response {
		req := httptest.NewRequest("GET", path, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Result()
	}
	start := get("/api/sso/start")
	if start.StatusCode != 303 {
		e.t.Fatalf("start: %d", start.StatusCode)
	}
	u, err := url.Parse(start.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	p.nonce, p.challenge = u.Query().Get("nonce"), u.Query().Get("code_challenge")
	flow := start.Cookies()[0]
	if flow.SameSite != http.SameSiteLaxMode {
		e.t.Fatal("the flow cookie must be Lax")
	}
	if state == "" {
		state = u.Query().Get("state")
	}
	back := get("/api/sso/callback?code=abc&state="+url.QueryEscape(state), flow)
	for _, c := range back.Cookies() {
		if c.Name == sessionCookie {
			return back.Header.Get("Location"), c
		}
	}
	return back.Header.Get("Location"), nil
}

func TestSSO(t *testing.T) {
	p := newIdP()
	defer p.Close()
	e := newEnv(t)
	if err := e.cfg.Update(func(c *config.Config) error {
		c.Admin.SSO = config.SSO{Issuer: p.URL, ClientID: "tamamo", ClientSecret: "s3cret",
			RedirectURL: "http://localhost:8081/api/sso/callback", AllowedEmails: []string{"admin@example.com"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := e.do("GET", "/api/state", "", nil, false); st.body["setup_required"] != false {
		t.Fatalf("a stranger could create the password login: %v", st.body)
	}

	loc, cookie := signIn(e, p, "")
	if loc != "/" && !strings.HasSuffix(loc, "../../") || cookie == nil {
		t.Fatalf("sign-in: %q %v", loc, cookie)
	}
	st := e.do("GET", "/api/state", "", cookie, false)
	if st.body["username"] != "Admin@Example.com" || st.body["has_picture"] != true || st.body["name"] != "Ada" {
		t.Fatalf("state: %v", st.body)
	}
	if r := e.do("GET", "/api/me/picture", "", cookie, false); r.code != 200 || len(r.raw) != len(onePixel) {
		t.Fatalf("picture: %d", r.code)
	}

	// The secret never reaches the web UI and saving doesn't wipe it.
	got := e.do("GET", "/api/config", "", cookie, false)
	if strings.Contains(got.raw, "s3cret") {
		t.Fatal("client secret leaked")
	}
	body, _ := json.Marshal(got.body["config"])
	if r := e.do("PUT", "/api/config", string(body), cookie, true); r.code != 200 {
		t.Fatalf("save: %d %s", r.code, r.raw)
	}
	if e.cfg.Stored().Admin.SSO.ClientSecret != "s3cret" {
		t.Fatal("client secret lost on save")
	}

	for name, change := range map[string]func(){
		"other address": func() { p.email = "eve@evil.test" },
		"unverified":    func() { p.email, p.verified = "admin@example.com", false },
	} {
		change()
		if loc, c := signIn(e, p, ""); c != nil || !strings.Contains(loc, "sso_error=denied") {
			t.Fatalf("%s: %q %v", name, loc, c)
		}
	}
	if loc, c := signIn(e, p, "forged"); c != nil || !strings.Contains(loc, "sso_error=expired") {
		t.Fatalf("forged state: %q", loc)
	}
}

func TestVerifiedRuleTester(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	body := `{"user_agent":"GPTBot","ip":"203.0.113.5",
	  "rules":[{"name":"AI","enabled":true,"action":"allow","verify":true,"match":{"user_agents":["*gptbot*"]}}],
	  "crawlers":{"action":"challenge","lists":[{"id":"openai-gptbot","url":"","add":[],"remove":[]},
	    {"id":"mine","name":"Mine","agents":["gptbot"],"add":["192.0.2.0/24"]}]}}`
	r := e.do("POST", "/api/test", body, c, true)
	if r.code != 200 || r.body["action"] != "challenge" {
		t.Fatalf("fake crawler: %d %s", r.code, r.raw)
	}
	r = e.do("POST", "/api/test", strings.Replace(body, "203.0.113.5", "192.0.2.5", 1), c, true)
	if r.body["action"] != "allow" {
		t.Fatalf("real crawler: %s", r.raw)
	}
}
