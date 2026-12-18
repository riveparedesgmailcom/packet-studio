import {
  Database,
  Globe,
  KeyRound,
  Monitor,
  Router,
  Server,
  Shield,
} from "lucide-react";
import type { Device, DeviceKind, Overlay, PacketSpec, Scenario } from "../../packet/types";
import { heading, pointAlong, shortestPath, type Point } from "../../packet/routing";
import { progressOf } from "../../packet/timeline";

const ICONS: Record<DeviceKind, typeof Monitor> = {
  client: Monitor,
  server: Server,
  router: Router,
  firewall: Shield,
  dns: Globe,
  directory: KeyRound,
  database: Database,
};

const TONE = {
  info: "bg-info text-bg",
  ok: "bg-primary text-primary-fg",
  warn: "bg-warning text-bg",
  danger: "bg-danger text-bg",
} as const;

function pointsFor(scenario: Scenario, from: string, to: string): Point[] {
  const path = shortestPath(scenario.links, from, to) ?? [from, to];
  return path.map((id) => {
    const device = scenario.devices.find((item) => item.id === id);
    return { x: device?.x ?? 50, y: device?.y ?? 50 };
  });
}

export function Topology({
  scenario,
  time,
  overlay,
  selectedId,
  onSelect,
}: {
  scenario: Scenario;
  time: number;
  overlay: Overlay;
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const visible = scenario.packets.filter((packet) => {
    const u = progressOf(packet, time);
    return u >= 0 && u < 1;
  });

  const hot = new Set<string>();
  for (const packet of visible) {
    const u = progressOf(packet, time);
    if (u < 0.18) hot.add(packet.from);
    if (u > 0.82) hot.add(packet.to);
  }

  return (
    <div className="relative h-full min-h-[420px] overflow-hidden bg-bg">
      <svg className="absolute inset-0 h-full w-full" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
        {scenario.links.map(([a, b]) => {
          const da = scenario.devices.find((device) => device.id === a);
          const db = scenario.devices.find((device) => device.id === b);
          if (!da || !db) return null;
          return (
            <line
              key={`${a}-${b}`}
              x1={da.x}
              y1={da.y}
              x2={db.x}
              y2={db.y}
              stroke="var(--color-line)"
              strokeWidth="0.6"
              vectorEffect="non-scaling-stroke"
            />
          );
        })}
      </svg>

      {scenario.devices.map((device) => (
        <DeviceNode key={device.id} device={device} hot={hot.has(device.id)} />
      ))}

      {visible.map((packet) => (
        <Flight
          key={packet.id}
          scenario={scenario}
          packet={packet}
          time={time}
          selected={selectedId === packet.id}
          onSelect={onSelect}
        />
      ))}

      {overlay !== "none" && <OverlayCard overlay={overlay} />}
    </div>
  );
}

function DeviceNode({ device, hot }: { device: Device; hot: boolean }) {
  const Icon = ICONS[device.kind];
  return (
    <div
      className={
        "absolute flex w-28 -translate-x-1/2 -translate-y-1/2 flex-col items-center gap-1 rounded-xl border px-2 py-2 text-center sm:w-32 " +
        (hot ? "border-primary bg-surface-2" : "border-line bg-surface")
      }
      style={{ left: `${device.x}%`, top: `${device.y}%` }}
    >
      <Icon className={hot ? "size-5 text-primary" : "size-5 text-muted"} aria-hidden="true" />
      <span className="text-xs font-medium text-fg">{device.label}</span>
      <span className="font-mono text-xs text-muted">{device.ip}</span>
    </div>
  );
}

function Flight({
  scenario,
  packet,
  time,
  selected,
  onSelect,
}: {
  scenario: Scenario;
  packet: PacketSpec;
  time: number;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  const pts = pointsFor(scenario, packet.from, packet.to);
  const u = progressOf(packet, time);
  const pos = pointAlong(pts, u);
  const angle = heading(pts, u);
  return (
    <button
      type="button"
      className="absolute -translate-x-1/2 -translate-y-1/2"
      style={{ left: `${pos.x}%`, top: `${pos.y}%` }}
      onClick={() => onSelect(packet.id)}
    >
      <span
        className={
          "mb-1 block max-w-44 rounded-md px-2 py-1 text-center text-xs leading-snug font-medium " +
          TONE[packet.tone] +
          (selected ? " ring-2 ring-fg" : "")
        }
      >
        {packet.label}
      </span>
      <span
        className={"mx-auto block size-2.5 rounded-full " + TONE[packet.tone]}
        style={{ transform: `rotate(${angle}deg)` }}
        aria-hidden="true"
      />
    </button>
  );
}

function OverlayCard({ overlay }: { overlay: Overlay }) {
  if (overlay === "memory-ok" || overlay === "memory-leak") {
    const leak = overlay === "memory-leak";
    const cells = leak
      ? [
          ["Payload", false],
          ["Unread", true],
          ["Unread", true],
          ["Unread", true],
        ]
      : [
          ["Payload", false],
          ["Payload", false],
          ["Untouched", false],
          ["Untouched", false],
        ];
    return (
      <aside className="absolute right-3 bottom-3 w-56 rounded-xl border border-line bg-surface p-3">
        <p className="text-xs font-medium text-fg">{leak ? "Process memory — extra copy" : "Process memory — bounded copy"}</p>
        <p className="mt-1 text-xs text-muted">Abstract blocks. Not recovered data.</p>
        <div className="mt-2 grid grid-cols-2 gap-1">
          {cells.map(([label, bad], index) => (
            <div
              key={`${label}-${index}`}
              className={
                "rounded-md border px-2 py-2 text-center text-xs " +
                (bad ? "border-danger text-danger" : "border-line text-muted")
              }
            >
              {label}
            </div>
          ))}
        </div>
      </aside>
    );
  }
  if (overlay === "defender") {
    return (
      <aside className="absolute right-3 bottom-3 w-64 rounded-xl border border-line bg-surface p-3">
        <p className="text-xs font-medium text-fg">Sensor view</p>
        <p className="mt-1 text-xs leading-relaxed text-muted">
          Addresses, sizes, and timing are visible. Secret bytes are not a labeled field. This is a teaching note, not a detection rule.
        </p>
      </aside>
    );
  }
  return (
    <aside className="absolute right-3 bottom-3 w-56 rounded-xl border border-primary bg-surface p-3">
      <p className="text-xs font-medium text-primary">Patched behavior</p>
      <p className="mt-1 text-xs leading-relaxed text-muted">The check holds. The earlier failure path does not repeat.</p>
    </aside>
  );
}
