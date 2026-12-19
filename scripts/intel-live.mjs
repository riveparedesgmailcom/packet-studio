/**
 * One live retrieval. Not part of npm test and not used by CI.
 * Usage: node --experimental-strip-types scripts/intel-live.mjs CVE-2026-155940
 */
import { gatherIntel } from "../src/packet/intel/retrieve.ts";

const id = process.argv[2] || "CVE-2026-155940";
const result = await gatherIntel(id, { refresh: true, cache: new Map() });
const evidence = result.lesson.evidence;
console.log(JSON.stringify({
  ok: result.ok,
  error: result.error ?? null,
  id: evidence.id,
  state: evidence.state,
  confidence: evidence.confidence,
  packets: result.lesson.scenario.packets.length,
  components: evidence.components,
  fixed: evidence.fixed ?? null,
  cvss: evidence.cvss ?? null,
  cwes: evidence.cwes,
  products: evidence.products,
  sources: evidence.sources,
  remediation: evidence.remediation ?? null,
  kev: evidence.kev,
}, null, 2));
