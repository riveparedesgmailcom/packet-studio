import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pointAlong, shortestPath } from "./routing.ts";
import { SCENARIOS } from "./scenarios.ts";
import { visiblePackets } from "./timeline.ts";

describe("routing", () => {
  it("walks intermediate devices instead of a single chord", () => {
    const tcp = SCENARIOS.tcp!;
    const path = shortestPath(tcp.links, "client", "server");
    assert.deepEqual(path, ["client", "router", "server"]);
    const points = path!.map((id) => {
      const device = tcp.devices.find((item) => item.id === id)!;
      return { x: device.x, y: device.y };
    });
    const mid = pointAlong(points, 0.5);
    const straightY = (points[0]!.y + points[2]!.y) / 2;
    assert.ok(Math.abs(mid.y - points[1]!.y) < Math.abs(straightY - points[1]!.y) || mid.y !== straightY);
    assert.ok(Math.abs(mid.y - points[1]!.y) < 8);
  });
});

describe("timeline", () => {
  it("removes a packet once it has arrived", () => {
    const heart = SCENARIOS.heartbleed!;
    const leak = heart.packets.find((packet) => packet.id === "hb-leak")!;
    assert.equal(visiblePackets(heart.packets, leak.start + 0.2).some((packet) => packet.id === "hb-leak"), true);
    assert.equal(visiblePackets(heart.packets, leak.start + leak.travel).some((packet) => packet.id === "hb-leak"), false);
  });

  it("gives the reviewed CVE lessons a real runtime", () => {
    assert.ok(SCENARIOS.heartbleed!.duration >= 45);
    assert.ok(SCENARIOS.log4shell!.duration >= 45);
    assert.ok(SCENARIOS.eternalblue!.duration >= 45);
  });

  it("does not draw impact as an extra packet", () => {
    const labels = SCENARIOS.heartbleed!.packets.map((packet) => packet.label.toLowerCase());
    assert.equal(labels.some((label) => label.includes("impact")), false);
  });
});
