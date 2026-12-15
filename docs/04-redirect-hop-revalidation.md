# 04 — Disable Blind Redirects or Re-Validate Every Hop
A public HTTPS endpoint can return `302 Found` pointing to `http://169.254.169.254/latest/meta-data/`. Either disable automatic redirects (`redirect: 'error'`) or re-run full scheme/port/CIDR validation on every hop.
