export type Suggestion = { id: string; label: string };

export type Resolve =
  | { kind: "scenario"; id: string }
  | { kind: "cve-library-miss"; cveId: string }
  | { kind: "invalid-cve"; raw: string }
  | { kind: "ambiguous"; query: string; options: Suggestion[] }
  | { kind: "unsupported"; query: string; suggestions: Suggestion[] };

const LIBRARY: Record<string, string> = {
  "cve-2014-0160": "heartbleed",
  "cve-2021-44228": "log4shell",
  "cve-2017-0144": "eternalblue",
};

/** Whole-token aliases. Substrings are never enough. */
const ALIAS: Record<string, string> = {
  tcp: "tcp",
  "tcp handshake": "tcp",
  "tcp three-way handshake": "tcp",
  "three-way handshake": "tcp",
  "three way handshake": "tcp",
  "3-way handshake": "tcp",
  http: "http",
  "http request": "http",
  https: "tls",
  tls: "tls",
  "tls handshake": "tls",
  dns: "dns",
  "dns resolution": "dns",
  kerberos: "kerberos",
  "kerberos authentication": "kerberos",
  heartbleed: "heartbleed",
  log4shell: "log4shell",
  log4j: "log4shell",
  eternalblue: "eternalblue",
  ssh: "ssh",
  "ssh handshake": "ssh",
};

export const LABELS: Record<string, string> = {
  tcp: "TCP three-way handshake",
  http: "HTTP request",
  tls: "TLS handshake",
  dns: "DNS resolution",
  kerberos: "Kerberos",
  heartbleed: "Heartbleed (CVE-2014-0160)",
  log4shell: "Log4Shell (CVE-2021-44228)",
  eternalblue: "EternalBlue (CVE-2017-0144)",
  ssh: "SSH handshake",
};

export const SUGGESTIONS: Suggestion[] = Object.entries(LABELS).map(([id, label]) => ({
  id,
  label,
}));

function normalize(raw: string): string {
  return raw.trim().replace(/\s+/g, " ").toLowerCase();
}

/** A CVE token bounded so extra digits or suffixes cannot borrow a shorter id. */
function extractCve(q: string): { id: string } | { invalid: string } | null {
  const bounded = q.match(/(?:^|[\s,;(])cve-(\d{4})-(\d+)(?=$|[\s,;).])/i);
  if (bounded) {
    const id = `CVE-${bounded[1]}-${bounded[2]}`;
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) return { invalid: id };
    return { id };
  }
  if (/\bcve-\d/i.test(q)) return { invalid: q.trim() };
  return null;
}

export function resolveQuery(raw: string): Resolve {
  const q = normalize(raw);
  if (!q) return { kind: "unsupported", query: "", suggestions: SUGGESTIONS.slice(0, 6) };

  const cve = extractCve(q);
  if (cve && "invalid" in cve) return { kind: "invalid-cve", raw: cve.invalid };
  if (cve && "id" in cve) {
    const hit = LIBRARY[cve.id.toLowerCase()];
    if (hit) return { kind: "scenario", id: hit };
    return { kind: "cve-library-miss", cveId: cve.id };
  }

  const exact = ALIAS[q];
  if (exact) return { kind: "scenario", id: exact };

  if (q.length >= 3) {
    const keys = Object.keys(ALIAS).filter((key) => key.includes(q));
    const ids = [...new Set(keys.map((key) => ALIAS[key]))];
    if (ids.length > 1) {
      return {
        kind: "ambiguous",
        query: raw.trim(),
        options: ids.map((id) => ({ id, label: LABELS[id] ?? id })),
      };
    }
  }

  return { kind: "unsupported", query: raw.trim(), suggestions: SUGGESTIONS.slice(0, 6) };
}
