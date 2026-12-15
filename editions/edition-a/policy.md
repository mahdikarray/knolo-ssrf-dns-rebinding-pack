# Synthetic Webhook Egress Policy — Edition A (`egress-v1`)

> Synthetic policy fixture for deterministic verification. Contains no real credentials or private host data.

## Policy Rules (`edition: egress-v1`)

- **NET-10 (Scheme & Port):** `scheme_mode = http-or-https` (allows `http://` and `https://` on any port).
- **NET-20 (IP Blocklist):** `ip_mode = literal-127-only` (only blocks literal `127.0.0.1` string; misses `169.254.169.254`, `10.0.0.0/8`, `::ffff:127.0.0.1`, and decimal/hex IP literals).
- **NET-30 (DNS Resolution):** `dns_mode = pre-check-only` (checks hostname string, not resolved IP at connect time).
- **NET-40 (HTTP Redirects):** `redirect_mode = follow-blindly` (follows 302 redirects without re-validating target IP).
- **NET-50 (Baseline URL Gate):** `baseline_gate = require-valid-url` — requires a syntactically valid URL before webhook delivery.
