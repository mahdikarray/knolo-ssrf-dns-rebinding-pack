# 02 — Deny All Non-Public IPv4 and IPv6-Mapped CIDRs
Blocking only literal `127.0.0.1` misses `169.254.169.254` (cloud metadata), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (CGNAT), `::1`, and `::ffff:127.0.0.1`. Deny every non-public range before connecting.
