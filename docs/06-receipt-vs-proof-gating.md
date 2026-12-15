# 06 — Receipt Integrity vs. Egress Proof Gating
A Knolo receipt proves retrieval integrity from a pinned V5 image; it does not prove that an egress policy blocks SSRF. Partial retrieval citing only `NET-50` must return `ABSTAIN` (`INCOMPLETE_EGRESS_POLICY_WINDOW`).
