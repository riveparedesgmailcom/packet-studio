import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CveRecord } from "./types.ts";
import { classifyWeakness, conceptualScenario, informationOnlyScenario } from "./classify.ts";
import {
  TEMPLATES,
  classFromPhrase,
  classOverview,
  classifyTemplate,
  scenarioFingerprint,
  scenarioFromTemplate,
  validateScenario,
  type TemplateId,
} from "./templates.ts";

function record(id: string, cwes: string[], description = "A documented weakness in a product."): CveRecord {
  return {
    id,
    description,
    cwes,
    kev: false,
    references: [{ url: `https://example.test/${id}`, source: "vendor" }],
  };
}

describe("class templates", () => {
  it("builds twenty distinct visualizations", () => {
    assert.equal(TEMPLATES.length, 20);
    const prints = TEMPLATES.map(scenarioFingerprint);
    assert.equal(new Set(prints).size, 20);
    const durations = new Set(TEMPLATES.map((template) => template.duration));
    assert.ok(durations.size >= 8);
    for (const template of TEMPLATES) {
      assert.deepEqual(validateScenario(template), []);
      assert.ok(template.packets.length >= 3);
      assert.equal(
        template.packets.some((packet) => packet.label === "Untrusted input"),
        false,
      );
      assert.ok(template.beats.some((beat) => beat.diagram?.kind === template.templateId));
    }
  });

  it("does not reuse one topology, stage list, or event sequence", () => {
    const kinds = TEMPLATES.map((template) => template.devices.map((device) => device.kind).join(","));
    const stages = TEMPLATES.map((template) => template.beats.map((beat) => beat.stage).join(","));
    const events = TEMPLATES.map((template) => template.packets.map((packet) => packet.label).join(","));
    const diagrams = TEMPLATES.map((template) =>
      template.beats.map((beat) => beat.diagram?.kind ?? "").filter(Boolean).join(","),
    );
    assert.equal(new Set(kinds).size, 20);
    assert.equal(new Set(stages).size, 20);
    assert.equal(new Set(events).size, 20);
    assert.equal(new Set(diagrams).size, 20);
  });

  it("fails closed when a CVE has no mapped weakness", () => {
    const bare = informationOnlyScenario(record("CVE-2024-9999", []));
    assert.equal(bare.confidence, "insufficient");
    assert.equal(bare.packets.length, 0);
    assert.deepEqual(validateScenario(bare), []);
    assert.equal(classifyWeakness(["NVD-CWE-noinfo"]), null);
    assert.equal(classifyWeakness([]), null);
  });

  it("routes documented classes to different pictures", () => {
    const cases: [string, TemplateId][] = [
      ["125", "memory-disclosure"],
      ["787", "memory-corruption"],
      ["287", "authentication"],
      ["862", "authorization"],
      ["269", "privilege"],
      ["200", "information-disclosure"],
      ["400", "denial-of-service"],
      ["20", "input-validation"],
      ["89", "database"],
      ["22", "path-traversal"],
      ["79", "web-trust"],
      ["1188", "cloud-config"],
      ["829", "supply-chain"],
      ["502", "deserialization"],
      ["362", "race"],
      ["327", "crypto"],
      ["384", "session"],
      ["918", "api"],
      ["653", "container"],
      ["319", "network-service"],
    ];
    const prints = new Set<string>();
    for (const [cwe, id] of cases) {
      assert.equal(classifyTemplate([`CWE-${cwe}`]), id);
      const scenario = conceptualScenario(record(`CVE-2019-${cwe.padStart(4, "0")}`, [`CWE-${cwe}`]), id);
      assert.equal(scenario.templateId, id);
      assert.equal(scenario.confidence, "conceptual");
      assert.ok(scenario.summary.includes("documented weakness"));
      assert.ok(scenario.citations.some((citation) => citation.href.includes("cwe.mitre.org")));
      prints.add(scenarioFingerprint(scenario));
    }
    assert.equal(prints.size, cases.length);
    const memory = scenarioFromTemplate(record("CVE-2014-0160", ["CWE-125"]), "memory-disclosure");
    const corrupt = scenarioFromTemplate(record("CVE-2019-0708", ["CWE-119"]), "memory-corruption");
    const sql = scenarioFromTemplate(record("CVE-2020-0001", ["CWE-89", "CWE-20"]), "database");
    assert.equal(classifyTemplate(["CWE-89", "CWE-20"]), "database");
    assert.notEqual(scenarioFingerprint(memory), scenarioFingerprint(corrupt));
    assert.notEqual(scenarioFingerprint(memory), scenarioFingerprint(sql));
    assert.notEqual(memory.devices.map((device) => device.kind).join(), corrupt.devices.map((device) => device.kind).join());
  });

  it("opens a class picture only for an exact class name", () => {
    assert.equal(classFromPhrase("path traversal"), "path-traversal");
    assert.equal(classFromPhrase("  Memory   Corruption "), "memory-corruption");
    assert.equal(classFromPhrase("tcp handshake"), null);
    assert.equal(classFromPhrase("handshake"), null);
    const overview = classOverview("database");
    assert.equal(overview.confidence, "conceptual");
    assert.equal(overview.templateId, "database");
    assert.ok(overview.citations[0]?.href.includes("cwe.mitre.org"));
  });

  it("uses the advisory text only to pick a clearer class, not to invent one", () => {
    assert.equal(classifyTemplate(["CWE-732"], "Local file permission is too broad."), "authorization");
    assert.equal(
      classifyTemplate(["CWE-732"], "The S3 bucket policy grants access to any caller."),
      "cloud-config",
    );
    assert.equal(classifyTemplate(["CWE-269"], "A container on Kubernetes can reach the host."), "container");
    assert.equal(classifyTemplate(["CWE-269"], "A local user reaches a higher context."), "privilege");
  });

  it("covers one hundred distinct CVE identifiers without collapsing classes", () => {
    const samples: CveRecord[] = [];
    TEMPLATES.forEach((template, index) => {
      const cwe = template.cwes[0]!;
      for (let copy = 0; copy < 4; copy += 1) {
        const id = `CVE-2030-${String(index * 10 + copy).padStart(4, "0")}`;
        samples.push(record(id, [`CWE-${cwe}`], `Synthetic advisory ${id} for class ${template.templateId}.`));
      }
    });
    for (let extra = 0; extra < 20; extra += 1) {
      samples.push(record(`CVE-2031-${String(extra).padStart(4, "0")}`, [], "No weakness classification was published."));
    }
    assert.equal(samples.length, 100);
    assert.equal(new Set(samples.map((item) => item.id)).size, 100);
    const byClass = new Map<string, string>();
    for (const sample of samples) {
      const id = classifyWeakness(sample.cwes, sample.description);
      const scenario = id ? conceptualScenario(sample, id) : informationOnlyScenario(sample);
      assert.deepEqual(validateScenario(scenario), []);
      if (!id) {
        assert.equal(scenario.packets.length, 0);
        continue;
      }
      const print = scenarioFingerprint(scenario);
      const previous = byClass.get(id);
      if (previous) assert.equal(print, previous);
      else byClass.set(id, print);
    }
    assert.equal(byClass.size, 20);
  });
});
