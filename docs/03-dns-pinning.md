# 03 — Resolve DNS Once and Pin the Validated IP
Checking a hostname string before `fetch()` is vulnerable to DNS rebinding. Resolve DNS once, validate every returned IP against public CIDRs, and connect directly to the validated IP with TLS SNI set to the hostname.
