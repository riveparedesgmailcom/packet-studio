import { curveBetween, pathPoints, pointAlong, segmentIndex, shortestPath } from "../src/packet/routing.ts";
import { frameScene, indexScene } from "../src/packet/scene.ts";

function grid(n) {
  const cols = Math.ceil(Math.sqrt(n));
  const rows = Math.ceil(n / cols);
  const devices = [];
  const links = [];
  for (let i = 0; i < n; i += 1) {
    const x = i % cols;
    const y = Math.floor(i / cols);
    devices.push({
      id: `d${i}`,
      label: `D${i}`,
      kind: "server",
      ip: "192.0.2.1",
      x: cols === 1 ? 50 : 6 + (x * 88) / (cols - 1),
      y: rows === 1 ? 50 : 12 + (y * 76) / (rows - 1),
    });
    if (x > 0) links.push([`d${i - 1}`, `d${i}`]);
    if (y > 0) links.push([`d${i - cols}`, `d${i}`]);
  }
  const packets = [];
  const count = Math.min(8, n - 1);
  for (let i = 0; i < count; i += 1) {
    packets.push({
      id: `p${i}`,
      from: `d${i}`,
      to: `d${n - 1 - (i % 3)}`,
      label: `Packet ${i}`,
      tone: i % 2 ? "ok" : "info",
      start: i,
      travel: 4,
      protocol: "TCP",
      srcPort: "1",
      dstPort: "2",
      length: "1",
      purpose: "",
      purposeEs: "",
      defender: "",
      layers: [],
      hex: "",
    });
  }
  return {
    id: `bench-${n}`,
    title: "Bench",
    titleEs: "Bench",
    summary: "",
    summaryEs: "",
    confidence: "conceptual",
    citations: [],
    duration: 40,
    devices,
    links,
    beats: [{ t: 0, stage: "A", title: "A", titleEs: "A", body: "A", bodyEs: "A" }],
    packets,
  };
}

function uncached(scene, time) {
  let acc = 0;
  for (const packet of scene.packets) {
    const u = (time - packet.start) / packet.travel;
    if (u < 0 || u >= 1) continue;
    const ids = shortestPath(scene.links, packet.from, packet.to) ?? [packet.from, packet.to];
    const anchors = ids.map((id) => {
      const device = scene.devices.find((item) => item.id === id);
      return { x: device?.x ?? 50, y: device?.y ?? 50 };
    });
    const pts = pathPoints(anchors);
    const point = pointAlong(pts, u);
    acc += point.x + segmentIndex(anchors, u);
  }
  for (const [a, b] of scene.links) {
    const da = scene.devices.find((item) => item.id === a);
    const db = scene.devices.find((item) => item.id === b);
    if (!da || !db) continue;
    acc += curveBetween(da, db)[4]?.y ?? 0;
  }
  return acc;
}

const results = [];
for (const n of [5, 20, 50, 100]) {
  const scene = grid(n);
  for (let i = 0; i < 8; i += 1) uncached(scene, 2.2);
  indexScene(scene);
  for (let i = 0; i < 8; i += 1) frameScene(scene, 2.2);
  const frames = n >= 50 ? 80 : 160;
  let acc = 0;
  const beforeStart = performance.now();
  for (let i = 0; i < frames; i += 1) acc += uncached(scene, 2.2);
  const before = performance.now() - beforeStart;
  const afterStart = performance.now();
  for (let i = 0; i < frames; i += 1) acc += frameScene(scene, 2.2).flights.length;
  const after = performance.now() - afterStart;
  results.push({
    n,
    frames,
    beforePerFrameMs: Number((before / frames).toFixed(3)),
    afterPerFrameMs: Number((after / frames).toFixed(3)),
    acc,
  });
}
console.log(JSON.stringify(results));
