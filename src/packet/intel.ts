import { fetchRecent, gatherIntel, type IntelLookup, type RecentPage, type RecentQuery } from "./intel/retrieve.ts";

export type { IntelLookup, RecentPage, RecentQuery };

/** Browser entry. Same call shape as the preview server functions. */
export function lookupIntel(input: { data: { cveId: string; refresh?: boolean } }): Promise<IntelLookup> {
  return gatherIntel(input.data.cveId, { refresh: Boolean(input.data.refresh) });
}

export function lookupRecent(input: { data: RecentQuery }): Promise<RecentPage> {
  return fetchRecent(input.data);
}
