import { COMPONENT_IDS, type ComponentId, type Evidence, selectComponents } from "./model.ts";

export interface AssistDraft {
  components: ComponentId[];
  abstain: boolean;
}

const ALLOWED_KEYS = new Set(["components", "abstain"]);

/** Reject unknown component ids and instruction-shaped keys. No network. */
export function validateAssist(input: unknown): { ok: true; draft: AssistDraft } | { ok: false; reason: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, reason: "Assist output must be an object." };
  const record = input as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_KEYS.has(key)) return { ok: false, reason: `Unexpected assist field: ${key}` };
  }
  if (typeof record.abstain !== "boolean") return { ok: false, reason: "abstain must be boolean." };
  if (!Array.isArray(record.components)) return { ok: false, reason: "components must be a list." };
  const components: ComponentId[] = [];
  for (const item of record.components) {
    if (typeof item !== "string" || !COMPONENT_IDS.includes(item as ComponentId)) {
      return { ok: false, reason: `Unknown component: ${String(item)}` };
    }
    components.push(item as ComponentId);
  }
  return { ok: true, draft: { components, abstain: record.abstain } };
}

/** Deterministic component choice when no model provider is configured. */
export function deterministicAssist(evidence: Pick<Evidence, "description" | "title" | "products" | "cwes">): AssistDraft {
  const components = selectComponents(
    `${evidence.title} ${evidence.description} ${evidence.products.join(" ")} ${evidence.cwes.join(" ")}`,
    evidence.products,
  );
  return { components, abstain: components.length === 0 };
}

/** Optional provider. A missing or invalid model falls back to the deterministic lesson. */
export async function optionalAssist(
  evidence: Evidence,
  provider?: { complete: (input: string) => Promise<unknown> },
): Promise<{ used: boolean; components: string[]; reason?: string }> {
  if (!provider) return { used: false, components: [...evidence.components], reason: "no provider" };
  try {
    const raw = await provider.complete(JSON.stringify({ id: evidence.id, allow: COMPONENT_IDS }));
    const parsed = validateAssist(raw);
    if (!parsed.ok) return { used: false, components: [...deterministicAssist(evidence).components], reason: parsed.reason };
    if (parsed.draft.abstain) return { used: false, components: [...deterministicAssist(evidence).components], reason: "abstain" };
    return { used: true, components: parsed.draft.components };
  } catch {
    return { used: false, components: [...deterministicAssist(evidence).components], reason: "provider failed" };
  }
}
