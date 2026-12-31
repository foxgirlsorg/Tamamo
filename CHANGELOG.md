# Changelog

Tamamo and its web UI are released together under the same version.

## v1.1.0 - 2026-12-31

### New

- **Verified crawlers.** A rule can require a crawler to connect from its owner's addresses, so a faked user agent no longer gets in. Lists for OpenAI, Anthropic, Perplexity, Google, Microsoft and Apple are built in, refreshed daily and editable; other search engines are checked by reverse DNS.
- **Browser check.** Visitors can be asked for the hash puzzle, a self-hosted browser check or both, per site and per rule. Automated and headless browsers are refused.
- **Honeypot.** Opening a trap page such as `/wp-login.php` bans the address.
- **Rate limit.** Stricter limits for chosen paths, temporary bans for addresses that keep going, and a limit per rule.
- **Single sign-on** for the admin web UI.
- **Redesigned web UI**, with a verified crawlers tab and a clearer view of what each request goes through.

### Upgrading

- Update the proxy and the web UI together.
- Everything new is off until you switch it on. Existing settings and visitor passes keep working.
- Back up the data folder first.
