import type { CveRecord, Scenario } from "./types";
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

/** Class model for a documented weakness. Not a reconstruction of the CVE. */
export function conceptualScenario(record: CveRecord, weakness: WeaknessClass): Scenario {
  return scenarioFromTemplate(record, weakness);
}
