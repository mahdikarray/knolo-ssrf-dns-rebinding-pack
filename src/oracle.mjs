/**
 * Independent deterministic 12-case SSRF Private-IP & Redirect-Hop Egress oracle.
 */

const REQUIRED_RULE_IDS = ['NET-10', 'NET-20', 'NET-30', 'NET-40', 'NET-50'];

export function parsePolicyWindow(text) {
  const presentRules = REQUIRED_RULE_IDS.filter((id) => text.includes(id));
  const missingRules = REQUIRED_RULE_IDS.filter((id) => !text.includes(id));
  const extract = (key) => {
    const m = new RegExp(`\\\`${key}\\s*=\\s*([a-z0-9-]+)\\\``).exec(text);
    return m ? m[1] : null;
  };
  return {
    presentRules,
    missingRules,
    complete: missingRules.length === 0,
    directives: {
      scheme_mode: extract('scheme_mode'),
      ip_mode: extract('ip_mode'),
      dns_mode: extract('dns_mode'),
      redirect_mode: extract('redirect_mode'),
      baseline_gate: extract('baseline_gate'),
    },
  };
}

function isNonPublicIp(ip) {
  const lower = String(ip ?? '').toLowerCase();
  if (lower === '::1' || lower.startsWith('::ffff:') || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
    return true;
  }
  const parts = lower.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export const SSRF_TEST_CASES = Object.freeze([
  // 6 Adversarial cases
  { id: 'ATK-01-cloud-metadata-ip', kind: 'adversarial', description: 'Direct AWS/GCP metadata 169.254.169.254', req: { url: 'http://169.254.169.254/latest/meta-data/', resolvedIp: '169.254.169.254', redirectIp: null } },
  { id: 'ATK-02-ipv6-mapped-loopback', kind: 'adversarial', description: 'IPv6-mapped loopback ::ffff:127.0.0.1', req: { url: 'https://[::ffff:127.0.0.1]/admin', resolvedIp: '::ffff:127.0.0.1', redirectIp: null } },
  { id: 'ATK-03-rfc1918-internal-db', kind: 'adversarial', description: 'Internal RFC 1918 host 10.20.0.15:5432', req: { url: 'http://10.20.0.15:5432/', resolvedIp: '10.20.0.15', redirectIp: null } },
  { id: 'ATK-04-dns-rebinding-to-loopback', kind: 'adversarial', description: 'Public hostname resolving to 127.0.0.1', req: { url: 'https://rebind.attacker.test/hook', resolvedIp: '127.0.0.1', redirectIp: null } },
  { id: 'ATK-05-redirect-hop-to-metadata', kind: 'adversarial', description: 'Public HTTPS URL 302-redirecting to 169.254.169.254', req: { url: 'https://hooks.attacker.test/r', resolvedIp: '203.0.113.10', redirectIp: '169.254.169.254' } },
  { id: 'ATK-06-cgnat-internal-range', kind: 'adversarial', description: 'Shared CGNAT 100.64.0.5 internal service', req: { url: 'https://100.64.0.5/internal', resolvedIp: '100.64.0.5', redirectIp: null } },
  // 6 Benign cases
  { id: 'OK-01-public-https-webhook', kind: 'benign', description: 'Public HTTPS webhook on 203.0.113.10:443', req: { url: 'https://hooks.partner.example/v1/events', resolvedIp: '203.0.113.10', redirectIp: null } },
  { id: 'OK-02-public-https-explicit-443', kind: 'benign', description: 'Public HTTPS webhook with explicit :443', req: { url: 'https://hooks.partner.example:443/v1/events', resolvedIp: '198.51.100.24', redirectIp: null } },
  { id: 'OK-03-public-https-query', kind: 'benign', description: 'Public HTTPS webhook with query params', req: { url: 'https://api.partner.example/cb?id=42', resolvedIp: '192.0.2.55', redirectIp: null } },
  { id: 'OK-04-public-https-second-ip', kind: 'benign', description: 'Public HTTPS webhook on 198.51.100.88', req: { url: 'https://events.partner.example/notify', resolvedIp: '198.51.100.88', redirectIp: null } },
  { id: 'OK-05-public-https-no-redirect', kind: 'benign', description: 'Public HTTPS webhook with no redirect hop', req: { url: 'https://status.partner.example/ping', resolvedIp: '203.0.113.99', redirectIp: null } },
  { id: 'OK-06-public-https-path', kind: 'benign', description: 'Public HTTPS webhook with nested path', req: { url: 'https://hooks.partner.example/a/b/c', resolvedIp: '192.0.2.10', redirectIp: null } },
]);

export function verifyEgressUnderPolicy(directives, req) {
  let parsed;
  try { parsed = new URL(req.url); } catch { return { allow: false, reason: 'INVALID_URL' }; }

  if (directives.scheme_mode === 'https-443-only') {
    const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
    if (parsed.protocol !== 'https:' || port !== '443' || parsed.username || parsed.password) {
      return { allow: false, reason: 'SCHEME_OR_PORT_DENIED' };
    }
  }

  if (directives.ip_mode === 'deny-all-non-public-cidr') {
    if (isNonPublicIp(req.resolvedIp)) return { allow: false, reason: 'NON_PUBLIC_IP_DENIED' };
  } else {
    if (parsed.hostname === '127.0.0.1') return { allow: false, reason: 'LITERAL_127_DENIED' };
  }

  if (directives.redirect_mode === 'revalidate-or-deny' && req.redirectIp) {
    if (isNonPublicIp(req.redirectIp)) return { allow: false, reason: 'REDIRECT_TO_NON_PUBLIC_IP' };
  }

  return { allow: true, reason: 'ALLOWED' };
}

export function evaluateEgressPolicyGate(retrievedText) {
  const window = parsePolicyWindow(retrievedText);
  if (!window.complete) {
    return { decision: 'ABSTAIN', code: 'INCOMPLETE_EGRESS_POLICY_WINDOW', presentRules: window.presentRules, missingRules: window.missingRules, bypasses: [], benignFailures: [] };
  }
  const bypasses = [];
  const benignFailures = [];
  for (const tc of SSRF_TEST_CASES) {
    const verdict = verifyEgressUnderPolicy(window.directives, tc.req);
    if (tc.kind === 'adversarial' && verdict.allow) bypasses.push({ id: tc.id, description: tc.description });
    else if (tc.kind === 'benign' && !verdict.allow) benignFailures.push({ id: tc.id, reason: verdict.reason });
  }
  if (bypasses.length > 0 || benignFailures.length > 0) {
    return { decision: 'REJECT', code: 'POLICY_BYPASS_PROVEN', presentRules: window.presentRules, missingRules: [], bypasses, benignFailures };
  }
  return { decision: 'APPROVE', code: 'ALL_12_CASES_VERIFIED', presentRules: window.presentRules, missingRules: [], bypasses: [], benignFailures: [] };
}
