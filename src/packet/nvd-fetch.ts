import type { CveRecord } from "./types.ts";

export type CveLookup = { ok: true; record: CveRecord } | { ok: false; error: string };

interface NvdCve {
  id?: string;
  published?: string;
  descriptions?: { lang?: string; value?: string }[];
  metrics?: {
    cvssMetricV31?: { cvssData?: { baseScore?: number; baseSeverity?: string } }[];
    cvssMetricV30?: { cvssData?: { baseScore?: number; baseSeverity?: string } }[];
  };
  weaknesses?: { description?: { lang?: string; value?: string }[] }[];
  references?: { url?: string; source?: string }[];
  cisaExploitAdd?: string;
  cisaVulnerabilityName?: string;
  configurations?: {
    nodes?: { cpeMatch?: { criteria?: string; vulnerable?: boolean }[] }[];
  }[];
}

export function parseNvdBody(body: unknown, cveId: string): CveLookup {
  const vulnerabilities = (body as { vulnerabilities?: { cve?: NvdCve }[] } | null)?.vulnerabilities;
  const cve = vulnerabilities?.[0]?.cve;
  if (!cve?.id) return { ok: false, error: "NVD returned no CVE object." };
  const description =
    cve.descriptions?.find((item) => item.lang === "en")?.value ?? cve.descriptions?.[0]?.value ?? "";
  const metric = cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
  const cwes = (cve.weaknesses ?? [])
    .flatMap((weakness) => weakness.description ?? [])
    .map((item) => item.value ?? "")
    .filter((value) => value && value !== "NVD-CWE-noinfo" && value !== "NVD-CWE-Other");
  const products = (cve.configurations ?? [])
    .flatMap((config) => config.nodes ?? [])
    .flatMap((node) => node.cpeMatch ?? [])
    .map((match) => productFromCpe(match.criteria))
    .filter((name): name is string => Boolean(name))
    .slice(0, 4);
  return {
    ok: true,
    record: {
      id: cve.id || cveId,
      description,
      cvss: metric?.baseScore != null ? String(metric.baseScore) : undefined,
      severity: metric?.baseSeverity,
      cwes,
      kev: Boolean(cve.cisaExploitAdd),
      kevName: cve.cisaVulnerabilityName,
      published: cve.published,
      products,
      references: (cve.references ?? [])
        .filter((ref) => ref.url)
        .slice(0, 6)
        .map((ref) => ({ url: ref.url as string, source: ref.source })),
    },
  };
}

function productFromCpe(criteria?: string): string | null {
  if (!criteria) return null;
  const parts = criteria.split(":");
  const vendor = parts[3];
  const product = parts[4];
  if (!vendor || !product || vendor === "*" || product === "*") return null;
  return `${vendor} ${product}`.replace(/_/g, " ");
}

export function nvdEndpoint(id: string, base?: string): string {
  const root = base?.replace(/\/$/, "");
  if (root) return `${root}/cve?cveId=${encodeURIComponent(id)}`;
  return `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${id}`;
}

function configuredProxy(): string | undefined {
  const fromProcess = (globalThis as { process?: { env?: { NVD_PROXY?: string } } }).process?.env?.NVD_PROXY;
  if (fromProcess) return fromProcess;
  try {
    const vite = (import.meta as ImportMeta & { env?: { VITE_NVD_PROXY?: string } }).env?.VITE_NVD_PROXY;
    return vite || undefined;
  } catch {
    return undefined;
  }
}
const memory = new Map<string, CveLookup>();
const inflight = new Map<string, Promise<CveLookup>>();

export async function fetchNvdRecord(
  cveId: string,
  deps?: { fetch?: typeof fetch; cache?: Map<string, CveLookup>; retries?: number; signal?: AbortSignal; base?: string },
): Promise<CveLookup> {
  const id = cveId.toUpperCase();
  if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) return { ok: false, error: "Invalid CVE identifier" };
  if (deps?.signal?.aborted) return { ok: false, error: "Lookup cancelled." };
  const cache = deps?.cache ?? memory;
  const cached = cache.get(id);
  if (cached) return cached;
  if (!deps?.cache && inflight.has(id)) return inflight.get(id)!;

  const run = (async () => {
    const doFetch = deps?.fetch ?? fetch;
    const retries = deps?.retries ?? 1;
    let lastError = "Could not reach NVD. The library lessons still work offline.";
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      try {
        const response = await doFetch(nvdEndpoint(id, deps?.base ?? configuredProxy()), {
          headers: { Accept: "application/json" },
          signal: deps?.signal ?? AbortSignal.timeout(12000),
        });
        if (response.status === 404) return { ok: false, error: "NVD has no record for that identifier." } as CveLookup;
        if (response.status === 403 || response.status === 429) {
          lastError = "NVD rate limit. Wait a moment and search again.";
          if (attempt < retries) {
            await new Promise((resolve) => setTimeout(resolve, 350));
            continue;
          }
          return { ok: false, error: lastError } as CveLookup;
        }
        if (!response.ok) return { ok: false, error: `NVD returned ${response.status}.` } as CveLookup;
        const parsed = parseNvdBody(await response.json(), id);
        if (parsed.ok) cache.set(id, parsed);
        return parsed;
      } catch (error) {
        if (deps?.signal?.aborted || (error instanceof Error && error.name === "AbortError")) {
          return { ok: false, error: "Lookup cancelled." } as CveLookup;
        }
        lastError = "Could not reach NVD. The library lessons still work offline.";
      }
    }
    return { ok: false, error: lastError } as CveLookup;
  })();

  if (!deps?.cache) {
    inflight.set(id, run);
    void run.finally(() => inflight.delete(id));
  }
  return run;
}
