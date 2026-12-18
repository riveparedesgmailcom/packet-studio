import { fetchNvdRecord, type CveLookup } from "./nvd-fetch.ts";

export type { CveLookup };

/** Browser-callable NVD lookup. Same call shape as the preview server function. */
export function lookupCve(input: { data: { cveId: string } }): Promise<CveLookup> {
  return fetchNvdRecord(input.data.cveId);
}
