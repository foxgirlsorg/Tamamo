package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/foxgirlsorg/tamamo/internal/config"
)

// Single sign-on: the OpenID Connect authorization code flow with PKCE. The ID
// token comes straight from the provider's token endpoint over TLS, which the
// specification accepts in place of checking its signature (Core 3.1.3.7).

const (
	ssoCookie    = "tamamo_sso"
	ssoTTL       = 10 * time.Minute
	ssoMaxFlows  = 1000
	pictureLimit = 1 << 20
)

var ssoClient = &http.Client{Timeout: 10 * time.Second}

type ssoFlow struct {
	nonce, verifier string
	expires         time.Time
}

type ssoFlows struct {
	mu sync.Mutex
	m  map[string]ssoFlow
}

func (f *ssoFlows) put(state string, v ssoFlow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]ssoFlow{}
	}
	now := time.Now()
	for k, old := range f.m {
		if now.After(old.expires) || len(f.m) >= ssoMaxFlows {
			delete(f.m, k)
		}
	}
	f.m[state] = v
}

// take returns the flow started with state, once.
func (f *ssoFlows) take(state string) (ssoFlow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[state]
	delete(f.m, state)
	return v, ok && time.Now().Before(v.expires)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type provider struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Userinfo      string `json:"userinfo_endpoint"`
}

func getJSON(ctx context.Context, req *http.Request, v any) error {
	res, err := ssoClient.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxJSONBody))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", req.URL.Host, res.Status)
	}
	return json.Unmarshal(b, v)
}

func discover(ctx context.Context, issuer string) (provider, error) {
	var p provider
	req, err := http.NewRequest(http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return p, err
	}
	if err := getJSON(ctx, req, &p); err != nil {
		return p, err
	}
	if strings.TrimSuffix(p.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
		return p, fmt.Errorf("the provider calls itself %q, not %q", p.Issuer, issuer)
	}
	if p.Authorization == "" || p.Token == "" {
		return p, errors.New("the provider's discovery document names no endpoints")
	}
	return p, nil
}

// ssoFail sends the browser back to the sign-in screen. The address is
// relative so a web UI under a sub-path keeps working.
func ssoFail(w http.ResponseWriter, r *http.Request, code string, err error) {
	if err != nil {
		slog.Warn("sso sign-in failed", "reason", code, "err", err)
	}
	http.Redirect(w, r, "../../?sso_error="+code, http.StatusSeeOther)
}

func (h *handler) ssoStart(w http.ResponseWriter, r *http.Request) {
	s := h.o.Config.Get().Admin.SSO
	if !s.Enabled() {
		writeError(w, http.StatusNotFound, "single sign-on is not set up")
		return
	}
	p, err := discover(r.Context(), s.Issuer)
	if err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	state, flow := randomToken(), ssoFlow{nonce: randomToken(), verifier: randomToken(), expires: time.Now().Add(ssoTTL)}
	h.sso.put(state, flow)
	// Lax: the provider sends the browser back from another site.
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: state, Path: "/", MaxAge: int(ssoTTL / time.Second),
		HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode})
	sum := sha256.Sum256([]byte(flow.verifier))
	u, err := url.Parse(p.Authorization)
	if err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.ClientID)
	q.Set("redirect_uri", s.RedirectURL)
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("nonce", flow.nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

type idClaims struct {
	Issuer   string `json:"iss"`
	Audience any    `json:"aud"`
	Party    string `json:"azp"`
	Expires  int64  `json:"exp"`
	Nonce    string `json:"nonce"`
	Subject  string `json:"sub"`
	Email    string `json:"email"`
	Verified any    `json:"email_verified"` // true, or "true" at some providers
	Name     string `json:"name"`
	Picture  string `json:"picture"`
}

func (c *idClaims) verifiedEmail() bool { return c.Verified == true || c.Verified == "true" }

func checkIDToken(token string, p provider, s *config.SSO, nonce string) (idClaims, error) {
	var c idClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, errors.New("the ID token is not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	var aud []string
	switch v := c.Audience.(type) {
	case string:
		aud = []string{v}
	case []any:
		for _, a := range v {
			if str, ok := a.(string); ok {
				aud = append(aud, str)
			}
		}
	}
	switch {
	case c.Issuer != p.Issuer:
		return c, errors.New("the ID token is from another issuer")
	case !slices.Contains(aud, s.ClientID), len(aud) > 1 && c.Party != s.ClientID:
		return c, errors.New("the ID token is for another client")
	case time.Now().After(time.Unix(c.Expires, 0)):
		return c, errors.New("the ID token has expired")
	case c.Nonce != nonce:
		return c, errors.New("the ID token answers another sign-in")
	}
	return c, nil
}

func (h *handler) ssoCallback(w http.ResponseWriter, r *http.Request) {
	s := h.o.Config.Get().Admin.SSO
	if !s.Enabled() {
		writeError(w, http.StatusNotFound, "single sign-on is not set up")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	c, err := r.Cookie(ssoCookie)
	if err != nil || c.Value == "" || c.Value != q.Get("state") {
		ssoFail(w, r, "expired", errors.New("state does not match"))
		return
	}
	flow, ok := h.sso.take(c.Value)
	if !ok {
		ssoFail(w, r, "expired", errors.New("unknown state"))
		return
	}
	if q.Get("code") == "" {
		ssoFail(w, r, "failed", fmt.Errorf("the provider answered %q", q.Get("error")))
		return
	}
	p, err := discover(r.Context(), s.Issuer)
	if err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {q.Get("code")},
		"redirect_uri":  {s.RedirectURL},
		"client_id":     {s.ClientID},
		"code_verifier": {flow.verifier},
	}
	if s.ClientSecret != "" {
		form.Set("client_secret", s.ClientSecret)
	}
	req, err := http.NewRequest(http.MethodPost, p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tok struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	if err := getJSON(r.Context(), req, &tok); err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	claims, err := checkIDToken(tok.ID, p, &s, flow.nonce)
	if err != nil {
		ssoFail(w, r, "failed", err)
		return
	}
	// Some providers give the profile only at the userinfo endpoint.
	if (claims.Email == "" || claims.Picture == "") && p.Userinfo != "" && tok.Access != "" {
		var info idClaims
		ureq, err := http.NewRequest(http.MethodGet, p.Userinfo, nil)
		if err == nil {
			ureq.Header.Set("Authorization", "Bearer "+tok.Access)
			err = getJSON(r.Context(), ureq, &info)
		}
		if err == nil && info.Subject == claims.Subject {
			if claims.Email == "" {
				claims.Email, claims.Verified = info.Email, info.Verified
			}
			if claims.Picture == "" {
				claims.Picture = info.Picture
			}
			if claims.Name == "" {
				claims.Name = info.Name
			}
		}
	}
	if !claims.verifiedEmail() || !s.Allows(claims.Email) {
		ssoFail(w, r, "denied", fmt.Errorf("%q is not allowed, or its address is not verified", claims.Email))
		return
	}
	sess := session{username: claims.Email, name: claims.Name}
	sess.picture, sess.pictureType = fetchPicture(r.Context(), claims.Picture)
	ttl := h.sessionTTL()
	setSessionCookie(w, r, h.sessions.add(sess, ttl), ttl)
	http.Redirect(w, r, "../../", http.StatusSeeOther)
}

// fetchPicture downloads the profile picture, so the web UI shows it from its
// own origin. Anything unexpected just means no picture.
func fetchPicture(ctx context.Context, from string) ([]byte, string) {
	u, err := url.Parse(from)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return nil, ""
	}
	res, err := ssoClient.Do(req)
	if err != nil {
		return nil, ""
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, pictureLimit+1))
	if err != nil || res.StatusCode != http.StatusOK || len(b) == 0 || len(b) > pictureLimit {
		return nil, ""
	}
	// The content, not the header, decides: only raster images pass.
	switch ct := http.DetectContentType(b); ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return b, ct
	}
	return nil, ""
}

func (h *handler) picture(w http.ResponseWriter, r *http.Request, s ctxSession) {
	sess, ok := h.sessions.get(s.token)
	if !ok || len(sess.picture) == 0 {
		writeError(w, http.StatusNotFound, "no picture")
		return
	}
	w.Header().Set("Content-Type", sess.pictureType)
	_, _ = w.Write(sess.picture)
}
