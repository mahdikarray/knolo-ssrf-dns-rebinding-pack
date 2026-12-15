# Synthetic Webhook Egress Policy — Edition B (`egress-v2`)

> Synthetic policy fixture for deterministic verification. Contains no real credentials or private host data.

## Policy Rules (`edition: egress-v2`)

- **NET-10 (Scheme & Port):** `scheme_mode = https-443-only` (requires `https:` scheme and port 443, no embedded userinfo).
- **NET-20 (IP Blocklist):** `ip_mode = deny-all-non-public-cidr` (blocks loopback, RFC 1918, link-local `169.254.0.0/16`, CGNAT `100.64.0.0/10`, and IPv6-mapped IPv4 `::ffff:*`).
- **NET-30 (DNS Resolution):** `dns_mode = pin-resolved-ip` (resolves DNS once, validates every resolved IP against public CIDR, and connects to pinned IP).
- **NET-40 (HTTP Redirects):** `redirect_mode = revalidate-or-deny` (disables automatic redirects or re-validates every hop against NET-10..30).
- **NET-50 (Baseline URL Gate):** `baseline_gate = require-valid-url` — requires a syntactically valid URL before webhook delivery.
