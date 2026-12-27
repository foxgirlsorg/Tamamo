package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// SSO lets admins sign in through an OpenID Connect provider (Authentik,
// Keycloak, Google, ...) besides the password.
type SSO struct {
	Issuer   string `json:"issuer" yaml:"issuer"`
	ClientID string `json:"client_id" yaml:"client_id"`
	// ClientSecret is never sent to the web UI; saving it empty keeps it.
	ClientSecret string `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	// RedirectURL is the web UI's address plus /api/sso/callback.
	RedirectURL string `json:"redirect_url" yaml:"redirect_url"`
	// Only these people may sign in.
	AllowedEmails  []string `json:"allowed_emails" yaml:"allowed_emails"`
	AllowedDomains []string `json:"allowed_domains" yaml:"allowed_domains"`
	// Label is the name on the sign-in button.
	Label string `json:"label" yaml:"label"`
}

// Enabled reports whether single sign-on is set up.
func (s *SSO) Enabled() bool { return s.Issuer != "" }

// Allows reports whether a verified email address may sign in.
func (s *SSO) Allows(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 1 {
		return false
	}
	return slices.Contains(s.AllowedEmails, email) || slices.Contains(s.AllowedDomains, email[at+1:])
}

func lowerList(in []string, trim string) []string {
	out := []string{}
	for _, v := range in {
		v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), trim)
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func validateSSO(s *SSO) error {
	s.Issuer = strings.TrimSpace(s.Issuer)
	s.ClientID = strings.TrimSpace(s.ClientID)
	s.RedirectURL = strings.TrimSpace(s.RedirectURL)
	s.Label = strings.TrimSpace(s.Label)
	s.AllowedEmails = lowerList(s.AllowedEmails, "")
	s.AllowedDomains = lowerList(s.AllowedDomains, "@")
	if !s.Enabled() {
		s.ClientSecret = ""
		return nil
	}
	u, err := url.Parse(s.Issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("sso issuer %q is not a web address", s.Issuer)
	}
	if h := u.Hostname(); u.Scheme != "https" && !(u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")) {
		return errors.New("the sso issuer must start with https://")
	}
	if s.ClientID == "" {
		return errors.New("sso needs a client ID")
	}
	r, err := url.Parse(s.RedirectURL)
	if err != nil || r.Host == "" || (r.Scheme != "https" && r.Scheme != "http") || !strings.HasSuffix(r.Path, "/api/sso/callback") {
		return errors.New("the sso redirect URL must be the web UI's address followed by /api/sso/callback")
	}
	if len(s.AllowedEmails) == 0 && len(s.AllowedDomains) == 0 {
		return errors.New("sso needs allowed emails or domains, or nobody could sign in")
	}
	return nil
}
