import type { CveRecord } from "./types";

interface NvdResponse {
  vulnerabilities?: {
    cve?: {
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
    };
  }[];
}

export type CveLookup = { ok: true; record: CveRecord } | { ok: false; error: string };

/** Browser-callable NVD lookup. Same call shape as the studio server function. */
export async function lookupCve(input: { data: { cveId: string } }): Promise<CveLookup> {
  const cveId = input.data.cveId.toUpperCase();
  if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) {
    return { ok: false, error: "Invalid CVE identifier" };
  }
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cveId}`;
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(12000),
    });
    if (response.status === 404) return { ok: false, error: "NVD has no record for that identifier." };
    if (response.status === 403 || response.status === 429) {
      return { ok: false, error: "NVD rate limit. Wait a moment and search again." };
    }
    if (!response.ok) return { ok: false, error: `NVD returned ${response.status}.` };
    const body = (await response.json()) as NvdResponse;
    const cve = body.vulnerabilities?.[0]?.cve;
    if (!cve?.id) return { ok: false, error: "NVD returned no CVE object." };
    const description =
      cve.descriptions?.find((item) => item.lang === "en")?.value ??
      cve.descriptions?.[0]?.value ??
      "";
    const metric =
      cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
    const cwes = (cve.weaknesses ?? [])
      .flatMap((weakness) => weakness.description ?? [])
      .map((item) => item.value ?? "")
      .filter((value) => value && value !== "NVD-CWE-noinfo" && value !== "NVD-CWE-Other");
    return {
      ok: true,
      record: {
        id: cve.id,
        description,
        cvss: metric?.baseScore != null ? String(metric.baseScore) : undefined,
        severity: metric?.baseSeverity,
        cwes,
        kev: Boolean(cve.cisaExploitAdd),
        kevName: cve.cisaVulnerabilityName,
        published: cve.published,
        references: (cve.references ?? [])
          .filter((ref) => ref.url)
          .slice(0, 6)
          .map((ref) => ({ url: ref.url as string, source: ref.source })),
      },
    };
  } catch {
    return { ok: false, error: "Could not reach NVD. The library lessons still work offline." };
  }
}
