package core

import "strings"

// Kinds of check a visitor can be asked to pass. They can be combined: a
// combined challenge asks for both, and its pass counts for either.
const (
	ChallengePoW     = "pow"         // the SHA-256 puzzle
	ChallengeBrowser = "browser"     // the browser check, see BrowserReport
	ChallengeBoth    = "pow+browser" // both at once
)

// ParseChallenge normalizes a challenge setting: names joined with "+" in any
// order, or "both". "" stays "" (not set). ok is false for unknown names.
func ParseChallenge(s string) (challenge string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "":
		return "", true
	case "both":
		return ChallengeBoth, true
	}
	out := ""
	for _, part := range strings.Split(s, "+") {
		switch part = strings.TrimSpace(part); part {
		case ChallengePoW, ChallengeBrowser:
			if out == "" {
				out = part
			} else {
				out = CombineChallenges(out, part)
			}
		default:
			return "", false
		}
	}
	return out, true
}

// HasPoW reports whether challenge includes the puzzle. Tokens and passes
// from before there were kinds have none and count as "pow".
func HasPoW(challenge string) bool {
	return challenge == "" || challenge == ChallengePoW || challenge == ChallengeBoth
}

// HasBrowser reports whether challenge includes the browser check.
func HasBrowser(challenge string) bool {
	return challenge == ChallengeBrowser || challenge == ChallengeBoth
}

// CombineChallenges returns the challenge that asks for everything a and b
// ask for.
func CombineChallenges(a, b string) string {
	switch pow, browser := HasPoW(a) || HasPoW(b), HasBrowser(a) || HasBrowser(b); {
	case pow && browser:
		return ChallengeBoth
	case browser:
		return ChallengeBrowser
	}
	return ChallengePoW
}

// Satisfies reports whether the pass proves everything challenge asks for,
// the puzzle at difficulty or more. It doesn't look at expiry, site or
// binding.
func (p PassClaims) Satisfies(challenge string, difficulty int) bool {
	if HasPoW(challenge) && (!HasPoW(p.T) || p.D < difficulty) {
		return false
	}
	if HasBrowser(challenge) && !HasBrowser(p.T) {
		return false
	}
	return HasPoW(challenge) || HasBrowser(challenge)
}
