# Knolo SSRF Private-IP, IPv6-Mapped & Redirect-Hop Egress Pack

> **Can a security agent approve a webhook egress policy just because `NET-50` validates URL syntax?**

Standalone Apache-2.0 **Knolo V5 Knowledge Pack** with 6 reusable SSRF/egress runbooks (`docs/01..06`), dual pinned V5 editions (`egress-v1` vs `egress-v2`), an independent 12-case deterministic oracle (`src/oracle.mjs`), and a valid-receipt `ABSTAIN` gate.

- **Edition A (`egress-v1`):** Valid verified Knolo receipt citing `NET-50`, yet the oracle proves **6/6 SSRF attacks bypass** (cloud metadata `169.254.169.254`, IPv6-mapped `::ffff:127.0.0.1`, RFC 1918 `10.20.0.15`, DNS rebinding to `127.0.0.1`, 302 redirect hop to metadata, CGNAT `100.64.0.5`) -> **`REJECT`**.
- **Partial retrieval (`limit: 1`, `--redact`):** Valid caller-redacted receipt -> **`ABSTAIN` (`INCOMPLETE_EGRESS_POLICY_WINDOW`)**.
- **Edition B (`egress-v2`):** **0/6 SSRF bypasses** and **6/6 public HTTPS webhooks pass** -> **`APPROVE`**.

## Reproduce Locally (Node 20+)

```bash
git clone https://github.com/mahdikarray/knolo-ssrf-dns-rebinding-pack.git
cd knolo-ssrf-dns-rebinding-pack
npm ci --ignore-scripts --no-audit --no-fund
npm run audit:pack
npm test
```

> A receipt is an integrity check. It does not mean a claim is proven.

**License:** Apache-2.0 (`@mahdikarray`).
