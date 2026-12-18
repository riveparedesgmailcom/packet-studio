import type { CveRecord, Scenario } from "./types.ts";
import { adaptScenario } from "./adapt.ts";
import {
  classifyTemplate,
  cweNumbers,
  informationOnlyScenario,
  scenarioFromTemplate,
  type TemplateId,
} from "./templates.ts";

/** @deprecated Use TemplateId. Kept so existing imports still type-check. */
export type WeaknessClass = TemplateId;

export { cweNumbers, informationOnlyScenario };

export function classifyWeakness(cwes: string[], description = ""): WeaknessClass | null {
  return classifyTemplate(cwes, description);
}

/** Class model, then adjusted when the advisory names an environment. */
export function conceptualScenario(record: CveRecord, weakness: WeaknessClass): Scenario {
  return adaptScenario(scenarioFromTemplate(record, weakness), record);
}
