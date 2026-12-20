import { memo, useEffect, useMemo, useRef, useState } from "react";
import { frameOffset, resetCamera, takeManualControl } from "../../packet/camera";
import { COLORS, frameScene, indexScene } from "../../packet/scene";
import type { Device, Diagram, Overlay, Scenario } from "../../packet/types";
import { stepScale } from "../../packet/viewport";
import { DeviceArt } from "./DeviceArt";

// Reserve room for the outer nodes while following a stage.
function focusShift(device?: Device) {
  return device ? { x: (50 - device.x) * 0.22, y: (50 - device.y) * 0.18 } : { x: 0, y: 0 };
}

export function Topology({
  scenario,
  time,
  overlay,
  selectedId,
  onSelect,
  onJump,
  onDepth,
  diagram,
  es = false,
  focus,
  reduced = false,
}: {
  scenario: Scenario;
  time: number;
  overlay: Overlay;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onDepth?: () => void;
  onJump?: (t: number) => void;
  diagram?: Diagram;
  es?: boolean;
  focus?: string;
  reduced?: boolean;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; px: number; py: number } | null>(null);
  const [scale, setScale] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [follow, setFollow] = useState(true);
  const [full, setFull] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [reduceMotion, setReduceMotion] = useState(reduced);
  const panRef = useRef(pan);
  const followRef = useRef(follow);
  const focusRef = useRef(focus);
  const scenarioRef = useRef(scenario);
  panRef.current = pan;
  followRef.current = follow;
  focusRef.current = focus;
  scenarioRef.current = scenario;

  useEffect(() => {
    const node = frame.current;
    if (!node) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const device = scenarioRef.current.devices.find((item) => item.id === focusRef.current);
      const taken = takeManualControl(panRef.current, focusShift(device), followRef.current);
      setPan(taken.pan);
      setFollow(false);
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
      if (document.querySelector("dialog[open]")) return;
      if (event.key === "+" || event.key === "=") {
        const device = scenarioRef.current.devices.find((item) => item.id === focusRef.current);
        const taken = takeManualControl(panRef.current, focusShift(device), followRef.current);
        setPan(taken.pan);
        setFollow(false);
        setScale((current) => stepScale(current, 1));
      } else if (event.key === "-" || event.key === "_") {
        const device = scenarioRef.current.devices.find((item) => item.id === focusRef.current);
        const taken = takeManualControl(panRef.current, focusShift(device), followRef.current);
        setPan(taken.pan);
        setFollow(false);
        setScale((current) => stepScale(current, -1));
      } else if (event.key === "0") {
        const next = resetCamera();
        setScale(next.scale);
        setPan(next.pan);
        setFollow(next.follow);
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
    const apply = () => setReduceMotion(media.matches || reduced);
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [reduced]);

  useEffect(() => {
    const next = resetCamera();
    setPan(next.pan);
    setScale(next.scale);
    setFollow(next.follow);
  }, [scenario.id]);

  const indexed = useMemo(() => indexScene(scenario), [scenario]);
  const drawn = frameScene(scenario, time, reduceMotion);
  const focused = indexed.byId.get(focus ?? "");
  const shift = focusShift(focused);
  const offset = frameOffset(pan, shift, follow);
  const focusScale = scale;
  const hotKey = [...drawn.hot].sort().join("|");

  const releaseFollow = () => {
    const taken = takeManualControl(pan, shift, follow);
    setPan(taken.pan);
    setFollow(false);
  };

  return (
    <div ref={frame} className={scenario.devices.some((device) => device.id === "app") ? "ps-stage ps-hostpath" : "ps-stage"}>
      <div className="ps-map">
      <div
        className="ps-camera"
        style={{
          transform: `translate(${offset.x}px, ${offset.y}px) scale(${focusScale})`,
          transition: dragging || reduceMotion ? "none" : "transform 0.55s ease",
        }}
        onPointerDown={(event) => {
          if (event.button !== 0) return;
          const target = event.target as HTMLElement;
          if (target.closest("button, a, aside")) return;
          const taken = takeManualControl(pan, shift, follow);
          setPan(taken.pan);
          setFollow(false);
          drag.current = { x: event.clientX, y: event.clientY, px: taken.pan.x, py: taken.pan.y };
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
        <svg className="ps-links" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <StaticLinks links={indexed.links} />
          {indexed.links
            .filter((link) => drawn.hotEdges.has(link.key))
            .map((link) => (
              <polyline key={`hot-${link.key}`} points={link.points} fill="none" stroke={COLORS.mint} strokeWidth="2.2" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
            ))}
        </svg>
        <ComputerFrame devices={scenario.devices} es={es} />
        <Devices devices={scenario.devices} hotKey={hotKey} />
        {drawn.pulses.map((pulse) => (
          <span key={pulse.id} className="ps-pulse" style={{ left: `${pulse.x}%`, top: `${pulse.y}%`, borderColor: pulse.color }} />
        ))}
        {drawn.flights.map((flight) => (
          <button
            key={flight.id}
            type="button"
            className={(flight.packet.protocol === "Conceptual" || flight.packet.protocol === "Internal" ? "ps-flow " : "") + "ps-packet" + (selectedId === flight.id ? " on" : "")}
            style={{ left: `${flight.x}%`, top: `${flight.y}%` }}
            onClick={() => onSelect(flight.id)}
          >
            <span className="ps-hidden">{flight.label}</span>
            <span className="ps-arrow" style={{ background: flight.color, transform: `rotate(${flight.angle}deg)` }} />
          </button>
        ))}
      </div>
      </div>
      <div className="ps-flight-list">
        {onJump && !drawn.flights.length && scenario.packets[0] && time < scenario.packets[0].start && (
          <button type="button" className="ps-jump" onClick={() => onJump(scenario.packets[0]!.start)}>
            {es ? "Ir al primer evento" : "Skip to first event"} · {scenario.packets[0].start}s →
          </button>
        )}
        {drawn.flights.map(({ id, color, label, packet }) => (
          <button type="button" key={id} style={{ color }} onClick={() => onSelect(id)} aria-pressed={selectedId === id}>
            {indexed.byId.get(packet.from)?.label} → {indexed.byId.get(packet.to)?.label} · {label}
          </button>
        ))}
      </div>
        {diagram ? (
          <DiagramCard diagram={diagram} es={es} className={overlayClass(scenario.devices)} />
        ) : (
          overlay !== "none" && <OverlayCard overlay={overlay} es={es} className={overlayClass(scenario.devices)} />
        )}
      <div className="ps-zoom">
        {onDepth && <button type="button" className="ps-depth" onClick={onDepth}>3D</button>}
        <button type="button" aria-label="Zoom out" onClick={() => { releaseFollow(); setScale((current) => stepScale(current, -1)); }}>−</button>
        <button
          type="button"
          aria-label="Reset view"
          onClick={() => {
            const next = resetCamera();
            setScale(next.scale);
            setPan(next.pan);
            setFollow(next.follow);
          }}
        >
          {Math.round(scale * 100)}%
        </button>
        <button
          type="button"
          aria-pressed={follow}
          aria-label={follow ? "Camera follows the stage" : "Camera is manual"}
          className={follow ? "on" : ""}
          onClick={() => {
            if (follow) releaseFollow();
            else { setScale(1); setPan({ x: 0, y: 0 }); setFollow(true); }
          }}
        >
          {follow ? (es ? "Sigue" : "Follow") : es ? "Fijo" : "Hold"}
        </button>
        <button type="button" aria-label="Zoom in" onClick={() => { releaseFollow(); setScale((current) => stepScale(current, 1)); }}>+</button>
        <button
          type="button"
          aria-label={full ? "Exit fullscreen" : "Fullscreen"}
          onClick={() => {
            const node = frame.current;
            if (!node) return;
            if (document.fullscreenElement === node) void document.exitFullscreen();
            else void node.requestFullscreen();
          }}
        >
          {full ? "⤓" : "⛶"}
        </button>
      </div>
    </div>
  );
}

const StaticLinks = memo(function StaticLinks({ links }: { links: { key: string; points: string }[] }) {
  return links.map((link) => (
    <polyline key={link.key} points={link.points} fill="none" stroke="#7099bb" strokeWidth="1.4" strokeDasharray="5 5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
  ));
});

function ComputerFrame({ devices, es }: { devices: Device[]; es: boolean }) {
  const inside = devices.filter((device) => device.id === "app" || device.id === "stack" || device.id === "nic");
  if (inside.length < 3) return null;
  const minX = Math.min(...inside.map((device) => device.x));
  const maxX = Math.max(...inside.map((device) => device.x));
  const minY = Math.min(...inside.map((device) => device.y));
  const maxY = Math.max(...inside.map((device) => device.y));
  const box = { x: minX - 7, y: minY - 16, w: maxX - minX + 14, h: maxY - minY + 30 };
  return (
    <>
      <div className="ps-pc" style={{ left: `${box.x}%`, top: `${box.y}%`, width: `${box.w}%`, height: `${box.h}%` }} />
      <span className="ps-pc-label" style={{ left: `${box.x}%`, top: `${box.y}%` }}>{es ? "Tu equipo" : "Your computer"}</span>
    </>
  );
}

const Devices = memo(function Devices({ devices, hotKey }: { devices: Device[]; hotKey: string }) {
  const hot = new Set(hotKey ? hotKey.split("|") : []);
  return devices.map((device) => (
    <div key={device.id} className={"ps-node" + (hot.has(device.id) ? " hot" : "")} style={{ left: `${device.x}%`, top: `${device.y}%` }}>
      <DeviceArt kind={device.kind} accent={hot.has(device.id) ? COLORS.mint : "#8fb0c8"} />
      <div className="ps-meta">
        <span className="ps-node-label">{device.label}</span>
        <span className="ps-node-ip">{device.ip}</span>
      </div>
    </div>
  ));
});

function overlayClass(devices: Device[]): string {
  const right = devices.filter((device) => device.x >= 68);
  const topBusy = right.some((device) => device.y < 45);
  const bottomBusy = right.some((device) => device.y > 55);
  if (!bottomBusy) return "ps-card ps-card-br";
  if (!topBusy) return "ps-card ps-card-tr";
  return "ps-card ps-card-br";
}

function DiagramCard({ diagram, es, className }: { diagram: Diagram; es: boolean; className: string }) {
  return (
    <aside className={className}>
      <p className="ps-card-title">{es ? diagram.titleEs : diagram.title}</p>
      <p className="ps-muted">{es ? diagram.noteEs : diagram.note}</p>
      <div className="ps-cells">
        {diagram.cells.map((cell) => (
          <div key={cell.label} className={`ps-cell ${cell.state}`}>{cell.label}</div>
        ))}
      </div>
    </aside>
  );
}

function OverlayCard({ overlay, es, className }: { overlay: Overlay; es: boolean; className: string }) {
  if (overlay === "memory-ok" || overlay === "memory-leak") {
    const leak = overlay === "memory-leak";
    const cells = leak
      ? [["Payload", false], ["Unread", true], ["Unread", true], ["Unread", true]]
      : [["Payload", false], ["Payload", false], ["Untouched", false], ["Untouched", false]];
    return (
      <aside className={className}>
        <p className="ps-card-title">{leak ? (es ? "Memoria — copia extra" : "Process memory — extra copy") : es ? "Memoria — copia limitada" : "Process memory — bounded copy"}</p>
        <p className="ps-muted">{es ? "Bloques abstractos. No son datos recuperados." : "Abstract blocks. Not recovered data."}</p>
        <div className="ps-cells">
          {cells.map(([label, bad], index) => (
            <div key={`${String(label)}-${index}`} className={"ps-cell " + (bad ? "bad" : "idle")}>{String(label)}</div>
          ))}
        </div>
      </aside>
    );
  }
  if (overlay === "defender") {
    return (
      <aside className={className}>
        <p className="ps-card-title">{es ? "Vista del sensor" : "Sensor view"}</p>
        <p className="ps-muted">
          {es
            ? "Direcciones, tamaños y tiempos se ven. Los bytes secretos no son un campo. Es una nota de clase, no una regla de detección."
            : "Addresses, sizes, and timing are visible. Secret bytes are not a labeled field. This is a teaching note, not a detection rule."}
        </p>
      </aside>
    );
  }
  return (
    <aside className={className}>
      <p className="ps-card-title ps-mint">{es ? "Comportamiento parcheado" : "Patched behavior"}</p>
      <p className="ps-muted">
        {es
          ? "La verificación se queda en el proceso. El descarte no viaja como otro paquete."
          : "The check stays in the process. The discard does not travel as another packet."}
      </p>
    </aside>
  );
}

