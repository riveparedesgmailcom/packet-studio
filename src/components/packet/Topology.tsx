import { useEffect, useRef, useState } from "react";
import {
  AppWindow,
  Box,
  Cloud,
  Cpu,
  Database,
  FolderTree,
  Globe,
  KeyRound,
  Maximize2,
  Minimize2,
  Minus,
  Monitor,
  Package,
  Plus,
  RotateCcw,
  Router,
  Server,
  Shield,
  Waypoints,
} from "lucide-react";
import type { Device, DeviceKind, Diagram, Overlay, PacketSpec, Scenario } from "../../packet/types";
import { heading, pointAlong, shortestPath, type Point } from "../../packet/routing";
import { progressOf } from "../../packet/timeline";
import { stepScale } from "../../packet/viewport";

const ICONS: Record<DeviceKind, typeof Monitor> = {
  client: Monitor,
  server: Server,
  router: Router,
  firewall: Shield,
  dns: Globe,
  directory: KeyRound,
  database: Database,
  browser: AppWindow,
  process: Cpu,
  cloud: Cloud,
  container: Box,
  file: FolderTree,
  api: Waypoints,
  dependency: Package,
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
  diagram,
  es = false,
  focus,
}: {
  scenario: Scenario;
  time: number;
  overlay: Overlay;
  selectedId: string | null;
  onSelect: (id: string) => void;
  diagram?: Diagram;
  es?: boolean;
  focus?: string;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; px: number; py: number } | null>(null);
  const [scale, setScale] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [full, setFull] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [reduceMotion, setReduceMotion] = useState(false);

  useEffect(() => {
    const node = frame.current;
    if (!node) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      setScale((current) => stepScale(current, event.deltaY < 0 ? 1 : -1));
    };
    const onFull = () => setFull(document.fullscreenElement === node);
    node.addEventListener("wheel", onWheel, { passive: false });
    document.addEventListener("fullscreenchange", onFull);
    return () => {
      node.removeEventListener("wheel", onWheel);
      document.removeEventListener("fullscreenchange", onFull);
    };
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT")) return;
      if (event.key === "+" || event.key === "=") setScale((current) => stepScale(current, 1));
      else if (event.key === "-" || event.key === "_") setScale((current) => stepScale(current, -1));
      else if (event.key === "0") {
        setScale(1);
        setPan({ x: 0, y: 0 });
      } else if (event.key === "f" || event.key === "F") {
        const node = frame.current;
        if (!node) return;
        if (document.fullscreenElement === node) void document.exitFullscreen();
        else void node.requestFullscreen();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const apply = () => setReduceMotion(media.matches);
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, []);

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

  const selected = scenario.packets.find((packet) => packet.id === selectedId) ?? null;
  const route = selected ? pointsFor(scenario, selected.from, selected.to) : null;
  const focused = scenario.devices.find((device) => device.id === focus);
  const shiftX = focused ? (50 - focused.x) * 3.4 : 0;
  const shiftY = focused ? (50 - focused.y) * 2.4 : 0;
  const focusScale = focused ? 1.08 : 1;

  return (
    <div
      ref={frame}
      className="relative h-full min-h-[420px] overflow-hidden bg-bg bg-[radial-gradient(circle_at_1px_1px,rgba(36,52,68,0.55)_1px,transparent_0)] bg-[size:22px_22px] [&:fullscreen]:h-screen [&:fullscreen]:min-h-0"
    >
      <div
        className="absolute inset-0 origin-center touch-none"
        style={{
          transform: `translate(${pan.x + shiftX}px, ${pan.y + shiftY}px) scale(${scale * focusScale})`,
          transition: dragging || reduceMotion ? "none" : "transform 0.55s ease",
        }}
        onPointerDown={(event) => {
          if (event.button !== 0) return;
          const target = event.target as HTMLElement;
          if (target.closest("button, a, aside")) return;
          drag.current = { x: event.clientX, y: event.clientY, px: pan.x, py: pan.y };
          setDragging(true);
          event.currentTarget.setPointerCapture(event.pointerId);
        }}
        onPointerMove={(event) => {
          const start = drag.current;
          if (!start) return;
          setPan({ x: start.px + event.clientX - start.x, y: start.py + event.clientY - start.y });
        }}
        onPointerUp={() => {
          drag.current = null;
          setDragging(false);
        }}
        onPointerCancel={() => {
          drag.current = null;
          setDragging(false);
        }}
      >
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
        {route && route.length > 1 && (
          <polyline
            points={route.map((point) => `${point.x},${point.y}`).join(" ")}
            fill="none"
            stroke="var(--color-primary)"
            strokeWidth="1.1"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        )}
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

      {diagram ? <DiagramCard diagram={diagram} es={es} /> : overlay !== "none" && <OverlayCard overlay={overlay} />}
      </div>
      <div className="absolute top-3 left-1/2 z-10 flex -translate-x-1/2 items-center gap-1 rounded-lg bg-bg/80 p-1">
        <button
          type="button"
          aria-label="Zoom out"
          className="rounded-md border border-line bg-surface p-1.5 text-fg"
          onClick={() => setScale((current) => stepScale(current, -1))}
        >
          <Minus className="size-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label="Reset view"
          className="rounded-md border border-line bg-surface px-2 py-1 font-mono text-xs text-muted"
          onClick={() => {
            setScale(1);
            setPan({ x: 0, y: 0 });
          }}
        >
          <RotateCcw className="mr-1 inline size-3" aria-hidden="true" />
          {Math.round(scale * 100)}%
        </button>
        <button
          type="button"
          aria-label="Zoom in"
          className="rounded-md border border-line bg-surface p-1.5 text-fg"
          onClick={() => setScale((current) => stepScale(current, 1))}
        >
          <Plus className="size-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label={full ? "Exit fullscreen" : "Fullscreen"}
          className="rounded-md border border-line bg-surface p-1.5 text-fg"
          onClick={() => {
            const node = frame.current;
            if (!node) return;
            if (document.fullscreenElement === node) void document.exitFullscreen();
            else void node.requestFullscreen();
          }}
        >
          {full ? <Minimize2 className="size-3.5" aria-hidden="true" /> : <Maximize2 className="size-3.5" aria-hidden="true" />}
        </button>
      </div>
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

function DiagramCard({ diagram, es }: { diagram: Diagram; es: boolean }) {
  const tone = {
    ok: "border-primary text-primary",
    bad: "border-danger text-danger",
    hot: "border-warning text-warning",
    idle: "border-line text-muted",
  } as const;
  return (
    <aside className="absolute right-3 bottom-3 w-64 rounded-xl border border-line bg-surface/95 p-3">
      <p className="text-xs font-medium text-fg">{es ? diagram.titleEs : diagram.title}</p>
      <p className="mt-1 text-xs leading-relaxed text-muted">{es ? diagram.noteEs : diagram.note}</p>
      <div className="mt-2 grid grid-cols-2 gap-1">
        {diagram.cells.map((cell) => (
          <div key={cell.label} className={`rounded-md border px-2 py-2 text-center text-xs ${tone[cell.state]}`}>
            {cell.label}
          </div>
        ))}
      </div>
    </aside>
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
