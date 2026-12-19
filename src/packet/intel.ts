import { fetchRecent, gatherIntel, type IntelLookup, type RecentPage, type RecentQuery } from "./intel/retrieve.ts";

export type { IntelLookup, RecentPage, RecentQuery };

function endpoint() {
  return typeof document !== "undefined" && document.querySelector('meta[name="packet-intel"]') ? "/intel" : undefined;
}

/** Browser entry. Same call shape as the preview server functions. */
export function lookupIntel(input: { data: { cveId: string; refresh?: boolean } }): Promise<IntelLookup> {
  return gatherIntel(input.data.cveId, { refresh: Boolean(input.data.refresh), worker: endpoint() });
}

export function lookupRecent(input: { data: RecentQuery }): Promise<RecentPage> {
  return fetchRecent(input.data, { worker: endpoint() });
}
