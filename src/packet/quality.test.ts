import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { classifyEnvironment, settingOf } from "./adapt.ts";
import { focusShift, frameOffset, resetCamera, takeManualControl } from "./camera.ts";
import { conceptualScenario } from "./classify.ts";
import { explanation } from "./levels.ts";
import { createLookupGate } from "./lookup-gate.ts";
import { fetchNvdRecord, nvdEndpoint, parseNvdBody } from "./nvd-fetch.ts";
import { exportWindow, frameCount, narrationScript } from "./export-plan.ts";
import { maxVisualGap } from "./pacing.ts";
import { curveBetween } from "./routing.ts";
import { getScenario } from "./scenarios.ts";
import { resolveQuery } from "./search.ts";
import { webvtt } from "./subtitles.ts";
import { TEMPLATES, scenarioFingerprint } from "./templates.ts";
import type { CveRecord } from "./types.ts";

function record(id: string, cwes: string[], description: string, products?: string[]): CveRecord {
  return { id, description, cwes, kev: false, references: [], products };
}

describe("pacing", () => {
  it("does not leave a long stretch with nothing moving", () => {
    for (const template of TEMPLATES) {
      assert.ok(maxVisualGap(template) <= 8, `${template.templateId} gap ${maxVisualGap(template)}`);
      assert.ok(template.duration < 80, template.templateId);
      assert.ok(template.packets.every((packet) => packet.travel >= 3.2));
    }
    const input = TEMPLATES.find((template) => template.templateId === "input-validation")!;
    assert.ok(input.duration < 70);
    assert.notEqual(input.packets[0]?.travel, 4.2);
  });

  it("does not space every class by the same four seconds", () => {
    const durations = TEMPLATES.map((template) => template.duration).sort((a, b) => a - b);
    const step = durations[1]! - durations[0]!;
    const arithmetic = durations.every((value, index) => {
      if (index === 0) return true;
      return Math.abs(value - durations[index - 1]! - step) < 0.11;
    });
    assert.equal(arithmetic, false);
    assert.ok(new Set(durations).size >= 8);
  });
});

describe("levels", () => {
  it("uses different text for beginner, intermediate, and advanced", () => {
    for (const template of TEMPLATES) {
      for (const beat of template.beats) {
        const beginner = explanation(beat, "beginner", false);
        const middle = explanation(beat, "intermediate", false);
        const advanced = explanation(beat, "advanced", false);
        assert.notEqual(beginner, middle);
        assert.notEqual(middle, advanced);
        assert.notEqual(explanation(beat, "beginner", true), explanation(beat, "intermediate", true));
      }
    }
    const heart = getScenario("heartbleed")!;
    const beat = heart.beats[0]!;
    assert.notEqual(explanation(beat, "beginner", false), explanation(beat, "intermediate", false));
    assert.notEqual(explanation(beat, "intermediate", false), explanation(beat, "advanced", false));
    assert.notEqual(explanation(beat, "beginner", true), explanation(beat, "advanced", true));
  });
});

describe("camera", () => {
  it("keeps a manual pan when the stage focus moves", () => {
    const shift = focusShift({ x: 16, y: 62 });
    const followed = frameOffset({ x: 0, y: 0 }, shift, true);
    assert.notEqual(followed.x, 0);
    const manual = takeManualControl({ x: 0, y: 0 }, shift, true);
    assert.equal(manual.follow, false);
    assert.equal(manual.pan.x, followed.x);
    const later = focusShift({ x: 80, y: 20 });
    const held = frameOffset(manual.pan, later, manual.follow);
    assert.equal(held.x, manual.pan.x);
    assert.equal(held.y, manual.pan.y);
    const reset = resetCamera();
    assert.equal(reset.follow, true);
    assert.deepEqual(frameOffset(reset.pan, later, reset.follow), later);
  });
});

describe("environment", () => {
  it("changes a web server and a local application inside the same class", () => {
    const web = conceptualScenario(
      record("CVE-2020-1234", ["CWE-125"], "Apache HTTP Server can return bytes past the requested buffer."),
      "memory-disclosure",
    );
    const local = conceptualScenario(
      record("CVE-2020-1235", ["CWE-125"], "A local desktop application reads past a buffer."),
      "memory-disclosure",
    );
    const plain = conceptualScenario(
      record("CVE-2020-1236", ["CWE-125"], "A documented weakness in a product."),
      "memory-disclosure",
    );
    assert.equal(web.confidence, "generated");
    assert.equal(local.confidence, "generated");
    assert.equal(plain.confidence, "conceptual");
    assert.equal(web.devices.find((device) => device.kind === "server")?.label, "Web server");
    assert.equal(local.devices.find((device) => device.kind === "server")?.label, "Local application");
    assert.notEqual(scenarioFingerprint(web), scenarioFingerprint(local));
    assert.equal(settingOf("nothing specific"), "generic");
    assert.equal(web.packets[0]?.label.includes("web server"), true);
    assert.equal(local.packets[0]?.label.includes("local application"), true);
  });

  it("does not treat a vendor or an operating system as a service", () => {
    assert.equal(settingOf("Apache Log4j library"), "library");
    assert.equal(settingOf("Windows kernel driver"), "driver");
    assert.equal(settingOf("Linux kernel"), "kernel");
    assert.equal(settingOf("Apache desktop application"), "desktop");
    assert.notEqual(settingOf("Apache Log4j library"), "web-server");
    assert.notEqual(settingOf("Windows kernel driver"), "service");
    assert.notEqual(settingOf("Linux kernel"), "service");
    assert.notEqual(settingOf("Apache desktop application"), "web-server");
    assert.equal(settingOf("nginx"), "web-server");
    assert.equal(settingOf("a Windows service failed to check a path"), "service");
    const conflict = classifyEnvironment("Apache HTTP Server library");
    assert.equal(conflict.kind, "unknown");
    assert.equal(conflict.confidence, "insufficient");
    assert.ok(conflict.conflicts.includes("web-server"));
    assert.ok(conflict.conflicts.includes("library"));
    const library = conceptualScenario(
      record("CVE-2021-44228", ["CWE-20"], "Apache Log4j library can pass a message to another component."),
      "input-validation",
    );
    assert.equal(library.devices.find((device) => device.label === "Library")?.kind, "dependency");
    assert.equal(library.confidence, "generated");
    const kernel = conceptualScenario(
      record("CVE-2024-0001", ["CWE-20"], "Linux kernel missed a bounds check."),
      "input-validation",
    );
    assert.equal(kernel.devices.some((device) => device.label === "Kernel"), true);
    assert.equal(kernel.devices.some((device) => device.label === "Linux service"), false);
  });

  it("reads a product name from a CPE when present", () => {
    const parsed = parseNvdBody(
      {
        vulnerabilities: [
          {
            cve: {
              id: "CVE-2016-20012",
              descriptions: [{ lang: "en", value: "OpenSSH before 8.5." }],
              weaknesses: [{ description: [{ lang: "en", value: "CWE-200" }] }],
              configurations: [{ nodes: [{ cpeMatch: [{ criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" }] }] }],
            },
          },
        ],
      },
      "CVE-2016-20012",
    );
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.deepEqual(parsed.record.products, ["openbsd openssh"]);
  });
});

describe("lookup", () => {
  it("drops an older request when a newer one has started", () => {
    const gate = createLookupGate();
    const first = gate.start();
    const second = gate.start();
    assert.equal(gate.isCurrent(first), false);
    assert.equal(gate.isCurrent(second), true);
  });

  it("retries a rate limit once and then caches the record", async () => {
    let calls = 0;
    const cache = new Map();
    const fetchImpl: typeof fetch = async () => {
      calls += 1;
      if (calls === 1) return new Response("", { status: 429 });
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2032-0001",
                descriptions: [{ lang: "en", value: "Example only." }],
                weaknesses: [{ description: [{ lang: "en", value: "CWE-400" }] }],
              },
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };
    const first = await fetchNvdRecord("CVE-2032-0001", { fetch: fetchImpl, cache, retries: 1 });
    const second = await fetchNvdRecord("CVE-2032-0001", { fetch: fetchImpl, cache, retries: 1 });
    assert.equal(first.ok, true);
    assert.equal(second.ok, true);
    assert.equal(calls, 2);
    if (first.ok) assert.equal(first.record.cwes[0], "CWE-400");
  });
});

describe("catalog", () => {
  it("keeps the new reviewed lessons off the TCP picture", () => {
    assert.deepEqual(resolveQuery("ICMP echo"), { kind: "scenario", id: "icmp" });
    assert.deepEqual(resolveQuery("ARP"), { kind: "scenario", id: "arp" });
    assert.deepEqual(resolveQuery("DHCP"), { kind: "scenario", id: "dhcp" });
    assert.deepEqual(resolveQuery("CVE-2014-6271"), { kind: "scenario", id: "shellshock" });
    assert.deepEqual(resolveQuery("NAT"), { kind: "scenario", id: "nat" });
    assert.deepEqual(resolveQuery("SMTP"), { kind: "scenario", id: "smtp" });
    assert.deepEqual(resolveQuery("IPv6"), { kind: "scenario", id: "ipv6" });
    assert.deepEqual(resolveQuery("QUIC"), { kind: "scenario", id: "quic" });
    assert.deepEqual(resolveQuery("FTP"), { kind: "scenario", id: "ftp" });
    assert.deepEqual(resolveQuery("LDAP"), { kind: "scenario", id: "ldap" });
    assert.deepEqual(resolveQuery("CVE-2019-0708"), { kind: "scenario", id: "bluekeep" });
    assert.deepEqual(resolveQuery("SMB"), { kind: "scenario", id: "smb" });
    assert.deepEqual(resolveQuery("IPsec"), { kind: "scenario", id: "ipsec" });
    assert.deepEqual(resolveQuery("DNS over HTTPS"), { kind: "scenario", id: "doh" });
    assert.deepEqual(resolveQuery("WebSocket"), { kind: "scenario", id: "websocket" });
    assert.deepEqual(resolveQuery("CVE-2020-1472"), { kind: "scenario", id: "zerologon" });
    assert.equal(getScenario("bluekeep")?.confidence, "reviewed");
    assert.equal(getScenario("bluekeep")?.packets.some((packet) => /craft|payload|exploit/i.test(packet.label)), false);
    assert.equal(getScenario("shellshock")?.confidence, "reviewed");
    assert.equal(getScenario("shellshock")?.packets.some((packet) => packet.label.includes("()")), false);
    assert.ok((getScenario("dhcp")?.packets.length ?? 0) >= 4);
    assert.ok(maxVisualGap(getScenario("icmp")!) <= 8);
    assert.ok(maxVisualGap(getScenario("shellshock")!) <= 8);
    for (const id of ["nat", "smtp", "ipv6", "quic", "ftp", "ldap", "bluekeep", "smb", "ipsec", "doh", "websocket", "zerologon"]) {
      const scenario = getScenario(id);
      assert.ok(scenario, id);
      assert.equal(scenario!.confidence, "reviewed");
      assert.ok(maxVisualGap(scenario!) <= 8, `${id} gap ${maxVisualGap(scenario!)}`);
      assert.ok(scenario!.citations.length > 0);
    }
  });
});

describe("export", () => {
  it("covers the whole lesson unless a stage or range is requested", () => {
    const heart = getScenario("heartbleed")!;
    const full = exportWindow(heart, { scope: "lesson", speed: 1, fps: 30 });
    assert.equal(full.start, 0);
    assert.equal(full.end, heart.duration);
    const stage = exportWindow(heart, { scope: "stage", stage: heart.beats[0]!.stage, speed: 1, fps: 30 });
    assert.equal(stage.start, heart.beats[0]!.t);
    assert.ok(stage.end < heart.duration);
    const range = exportWindow(heart, { scope: "range", rangeStart: 10, rangeEnd: 18, speed: 1, fps: 30 });
    assert.equal(range.start, 10);
    assert.equal(range.end, 18);
    assert.equal(frameCount(full, 30, 1), Math.ceil(heart.duration * 30));
    const script = narrationScript(heart, "beginner", false);
    assert.match(script, /does not call a paid voice service/);
    assert.notEqual(script, narrationScript(heart, "advanced", false));
    const curve = curveBetween({ x: 0, y: 0 }, { x: 100, y: 0 });
    assert.notEqual(curve[5]!.y, 0);
  });
});
describe("subtitles", () => {
  it("writes a WebVTT track whose cues change with the reading level", () => {
    const heart = getScenario("heartbleed")!;
    const beginner = webvtt(heart, "beginner", false);
    const middle = webvtt(heart, "intermediate", false);
    const advanced = webvtt(heart, "advanced", true);
    assert.match(beginner, /^WEBVTT/);
    assert.match(beginner, /-->/);
    assert.notEqual(beginner, middle);
    assert.notEqual(middle, advanced);
  });
});

describe("cancellation", () => {
  it("does not call the network when the signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    let calls = 0;
    const fetchImpl: typeof fetch = async () => {
      calls += 1;
      return new Response("{}", { status: 200 });
    };
    const result = await fetchNvdRecord("CVE-2031-0002", {
      fetch: fetchImpl,
      cache: new Map(),
      signal: controller.signal,
      retries: 1,
    });
    assert.equal(result.ok, false);
    assert.equal(calls, 0);
  });

  it("uses a configured proxy without calling NVD directly", () => {
    assert.equal(
      nvdEndpoint("CVE-2014-0160", "https://proxy.example"),
      "https://proxy.example/cve?cveId=CVE-2014-0160",
    );
    assert.match(nvdEndpoint("CVE-2014-0160"), /services\.nvd\.nist\.gov/);
  });
});

it("teaches each heartbeat step at three levels in both languages", () => {
  const scenario = getScenario("heartbleed")!;
  assert.equal(scenario.beats.length, 8);
  for (const beat of scenario.beats) {
    const texts = [beat.beginner, beat.body, beat.advanced, beat.beginnerEs, beat.bodyEs, beat.advancedEs];
    assert.ok(texts.every(value => value && value.length > 30));
    assert.equal(new Set(texts).size, 6);
  }
  assert.match(scenario.beats[6]!.body, /cannot read the inner length/);
});
