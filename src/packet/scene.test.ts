import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { invalidExportRange } from "./export-plan.ts";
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
  });
});
