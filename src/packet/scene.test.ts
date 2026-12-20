import { boundaries, huntResult } from "./investigation.ts";
import { incidentExample } from "./telemetry.ts";
import { filterSoc, socCsv, socJson, socTimeline } from "./soc.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { alignImportedAudio, invalidExportRange } from "./export-plan.ts";
import { pathPoints, pointAlong, segmentIndex } from "./routing.ts";
import { SCENARIOS } from "./scenarios.ts";
import { frameScene, hopIndex, indexScene, pointOn, routeFor } from "./scene.ts";
import { webvtt } from "./subtitles.ts";
import { activeBeat, beatIndex } from "./timeline.ts";

describe("scene cache", () => {
  it("reuses one index and matches the uncached curve sample", () => {
    const tcp = SCENARIOS.tcp!;
    const first = indexScene(tcp);
    assert.equal(indexScene(tcp), first);
    assert.equal(first.byId.get("router")?.kind, "router");
    const route = routeFor(tcp, "client", "server");
    assert.deepEqual(route.ids, ["client", "router", "server"]);
    for (const t of [0.15, 0.4, 0.63, 0.9]) {
      const cached = pointOn(route.curve, t);
      const plain = pointAlong(route.curve.points, t);
      assert.ok(Math.abs(cached.x - plain.x) < 1e-9);
      assert.ok(Math.abs(cached.y - plain.y) < 1e-9);
      assert.equal(hopIndex(route.hops, t), segmentIndex(route.hops.points, t));
    }
    const anchors = route.ids.map((id) => first.byId.get(id)!);
    const samples = pathPoints(anchors);
    assert.equal(samples.length, route.curve.points.length);
  });

  it("drops a packet at arrival and pulses the destination instead", () => {
    const heart = SCENARIOS.heartbleed!;
    const leak = heart.packets.find((packet) => packet.id === "hb-leak")!;
    const flying = frameScene(heart, leak.start + 0.2);
    assert.equal(flying.flights.some((flight) => flight.id === "hb-leak"), true);
    assert.equal(flying.flights.some((flight) => flight.label.toLowerCase().includes("impact")), false);
    const done = frameScene(heart, leak.start + leak.travel);
    assert.equal(done.flights.some((flight) => flight.id === "hb-leak"), false);
    assert.equal(done.pulses.some((pulse) => pulse.id === "hb-leak"), true);
  });

  it("binary-searches beats the same way as a forward scan", () => {
    const heart = SCENARIOS.heartbleed!;
    for (let time = 0; time <= heart.duration; time += 3.5) {
      let linear = 0;
      heart.beats.forEach((beat, index) => {
        if (beat.t <= time) linear = index;
      });
      assert.equal(beatIndex(heart, time), linear);
      assert.equal(activeBeat(heart.beats, time)?.t, heart.beats[linear]!.t);
    }
  });
});

describe("export range and cues", () => {
  it("rejects an inverted range and rebases partial cues", () => {
    const heart = SCENARIOS.heartbleed!;
    assert.equal(invalidExportRange(heart.duration, 10, 18), null);
    assert.match(invalidExportRange(heart.duration, 18, 10) ?? "", /after the start/);
    assert.match(invalidExportRange(heart.duration, -1, 4) ?? "", /outside/);
    const full = webvtt(heart, "beginner", false);
    const slice = webvtt(heart, "beginner", false, { start: 18, end: 30 });
    assert.match(full, /^WEBVTT/);
    assert.match(slice, /00:00:00\.000 -->/);
    assert.equal(slice.includes("00:00:18.000"), false);
    const half = webvtt(heart, "beginner", false, { start: 18, end: 30, speed: 0.5 });
    const twice = webvtt(heart, "beginner", false, { start: 18, end: 30, speed: 2 });
    const four = webvtt(heart, "beginner", false, { start: 18, end: 30, speed: 4 });
    assert.match(half, /00:00:00\.000 --> 00:00:24\.000/);
    assert.match(twice, /00:00:00\.000 --> 00:00:06\.000/);
    assert.match(four, /00:00:00\.000 --> 00:00:03\.000/);
    assert.match(webvtt(heart, "beginner", false, { start: 0, end: 8, speed: 4 }), /00:00:00\.000 --> 00:00:02\.000/);
  });

  it("keeps imported audio on the same lesson sample at every export speed", () => {
    const span = { start: 10, end: 18 };
    for (const speed of [0.5, 1, 2, 4]) {
      const aligned = alignImportedAudio(span, speed, 120);
      assert.equal(aligned.ok, true);
      if (!aligned.ok) continue;
      assert.equal(aligned.align.rate, speed);
      assert.equal(aligned.align.offset, 10);
      assert.ok(Math.abs(aligned.align.mediaSeconds - 8 / speed) < 1e-9);
      assert.ok(Math.abs(aligned.align.consumed - 8) < 1e-9);
      const lessonTime = 14;
      const mediaTime = (lessonTime - span.start) / speed;
      const heard = aligned.align.offset + mediaTime * aligned.align.rate;
      assert.ok(Math.abs(heard - lessonTime) < 1e-9, `${speed}× heard ${heard}`);
    }
    const early = alignImportedAudio({ start: 30, end: 40 }, 2, 12);
    assert.equal(early.ok, false);
    const short = alignImportedAudio({ start: 4, end: 20 }, 4, 10);
    assert.equal(short.ok, true);
    if (short.ok) assert.ok(Math.abs(short.align.consumed - 6) < 1e-9);
  });
});

it("clips short cues at both the next stage and the export boundary", () => {
  const track = webvtt(SCENARIOS.heartbleed!, "intermediate", false, {start: 41.9, end: 42.1, speed: 2});
  assert.deepEqual(track.split("\n").filter(line => line.includes("-->")), [
    "00:00:00.000 --> 00:00:00.050",
    "00:00:00.050 --> 00:00:00.100",
  ]);
});

it("separates lab impact from suspicious activity and avoids unsupported attribution", () => {
  const base = SCENARIOS.heartbleed!;
  const sample = incidentExample(base)!;
  assert.equal(sample.lines.length, 2);
  assert.ok(sample.lines.every(line => line.includes("trace_id=demo-42")));
  assert.match(sample.lines[1]!, /extra_memory_bytes/);
  const live = { ...base, id: "intel-CVE-2026-155940" };
  assert.match(incidentExample(live)!.lines[1]!, /route=restricted/);
  assert.equal(incidentExample({ ...live, confidence: "insufficient" }), null);
  const unknown = { ...base, id: "intel-CVE-2026-1559400" };
  assert.equal(incidentExample(unknown), null);
  assert.equal(incidentExample({ ...unknown, templateId: "authorization" })!.exact, false);
  assert.equal(incidentExample(SCENARIOS.http!), null);
});

it("anchors observations to the Heartbleed check and reply before the patch", () => {
  const h = SCENARIOS.heartbleed!;
  const log = incidentExample(h)!;
  assert.equal(log.times[0], 35.2);
  assert.equal(log.times[1], 43);
  assert.ok(log.times[1]! >= h.beats[4]!.t && log.times[1]! < h.beats[5]!.t);
  assert.equal(incidentExample(SCENARIOS.log4shell!)!.supplemental.length, 2);
});

it("exports timeline-aligned synthetic SOC rows without exploit text", () => {
  const heart = socTimeline(SCENARIOS.heartbleed!);
  assert.ok(heart);
  assert.ok(heart.some((row) => row.sensor === "firewall" && row.role === "suspicious"));
  assert.ok(heart.some((row) => row.role === "scenario-evidence"));
  assert.ok(heart.some((row) => row.role === "investigation"));
  assert.equal(filterSoc(heart, { time: 0 }).length, 0);
  assert.ok(filterSoc(heart, { time: 36, sensor: "firewall" }).every((row) => row.sensor === "firewall"));
  const shell = socTimeline(SCENARIOS.log4shell!)!;
  assert.ok(shell.some((row) => row.sensor === "zeek"));
  assert.ok(shell.some((row) => row.sensor === "sysmon"));
  assert.ok(shell.some((row) => row.sensor === "dns"));
  const blob = socJson(heart) + socCsv(shell) + socJson(shell);
  assert.equal(blob.includes("%0A"), false);
  assert.equal(blob.includes("() {"), false);
  assert.equal(blob.includes("jndi:"), false);
  assert.equal(socTimeline(SCENARIOS.http!), null);
  const generated = socTimeline({ ...SCENARIOS.heartbleed!, id: "intel-CVE-2030-1001", templateId: "authorization", confidence: "generated" })!;
  assert.equal(generated.some((row) => row.role === "scenario-evidence"), false);
  assert.ok(generated.some((row) => row.sensor === "web"));
  assert.match(socCsv(generated), /synthetic/);
});

it("checks event order, playback visibility and trace identity before crediting a hunt", () => {
  const rows = socTimeline(SCENARIOS.heartbleed!)!;
  assert.equal(rows.find(r=>r.id === "signal")!.sensor,"tls-debug");
  const picks = new Set(["signal", "effect"]);
  assert.equal(huntResult(rows,picks,0),false);
  assert.equal(huntResult(rows,picks,66),true);
  assert.equal(huntResult(rows.map(r=>r.id==="effect"?{...r,fields:"trace_id=different"}:r),picks,66),false);
  assert.equal(huntResult(rows.map(r=>r.id==="effect"?{...r,t:0}:r),picks,66),false);
  assert.equal(huntResult(rows,new Set(["signal","scenario"]),66),false);
  assert.equal(boundaries(SCENARIOS.heartbleed!)[0]!.events.length,7);
});
it("uses the source field even when an audit message mentions authentication",()=>{
  const lesson = {...SCENARIOS.heartbleed!,id:"intel-CVE-2026-155940"};
  assert.equal(socTimeline(lesson)!.find(r=>r.id==="effect")!.sensor,"audit");
  const dns=socTimeline(SCENARIOS.log4shell!)!.find(r=>r.sensor==="dns")!;
  assert.match(dns.fields,/NOERROR answer=198\.51\.100\.7/);
});
