import { useState } from "react";
import {
  LOG_SOURCES,
  PROTOCOLS,
  protocolsForLog,
  type LogId,
  type LogLanding,
  type ProtocolEntry,
} from "../../packet/protocol-atlas";

export function ProtocolAtlas({
  es,
  time,
  activeId,
  onSeek,
  onOpen,
}: {
  es: boolean;
  time: number;
  activeId: string | null;
  onSeek: (time: number) => void;
  onOpen: (id: string) => void;
}) {
  const [log, setLog] = useState<LogId | "all">("firewall");
  const protocols = protocolsForLog(log);
  const entry = activeId ? PROTOCOLS.find((item) => item.id === activeId) ?? null : null;

  return (
    <div className="ps-atlas">
      <div className="ps-atlas-logs" role="tablist" aria-label={es ? "Registros" : "Logs"}>
        <button type="button" aria-pressed={log === "all"} className={log === "all" ? "on" : ""} onClick={() => setLog("all")}>
          <b>{es ? "Todos" : "All logs"}</b>
          <span>{PROTO_COUNT}</span>
        </button>
        {LOG_SOURCES.map((source) => (
          <button key={source.id} type="button" aria-pressed={log === source.id} className={log === source.id ? "on" : ""} onClick={() => setLog(source.id)}>
            <b>{es ? source.nameEs : source.name}</b>
            <span>{protocolsForLog(source.id).length}</span>
          </button>
        ))}
      </div>
      <div className="ps-atlas-main">
        <p className="ps-atlas-note">
          {log === "all"
            ? es
              ? "Elige un protocolo. La SD-WAN se reproduce en la pestaña Red."
              : "Choose a protocol. The SD-WAN plays on the Network tab."
            : es
              ? LOG_SOURCES.find((source) => source.id === log)?.hintEs
              : LOG_SOURCES.find((source) => source.id === log)?.hint}
        </p>
        <div className="ps-atlas-protos">
          {protocols.map((item) => (
            <button key={item.id} type="button" aria-pressed={activeId === item.id} className={activeId === item.id ? "on" : ""} onClick={() => onOpen(item.id)}>
              <b>{es ? item.nameEs : item.name}</b>
              <span>{item.ports}</span>
            </button>
          ))}
        </div>
        {entry ? (
          <Landings es={es} time={time} entry={entry} log={log} onSeek={onSeek} />
        ) : (
          <div className="ps-stage ps-atlas-empty">
            <p>{es ? "Elige un protocolo. La animación se abre en Red." : "Choose a protocol. The animation opens on Network."}</p>
          </div>
        )}
      </div>
    </div>
  );
}

const PROTO_COUNT = protocolsForLog("all").length;

function Landings({
  es,
  time,
  entry,
  log,
  onSeek,
}: {
  es: boolean;
  time: number;
  entry: ProtocolEntry;
  log: LogId | "all";
  onSeek: (time: number) => void;
}) {
  const present = entry.landings.filter((landing) => landing.present);
  const missing = entry.landings.filter((landing) => !landing.present);
  const started = present.filter((landing) => time >= landing.t);
  const currentT = started[started.length - 1]?.t;
  return (
    <div className="ps-landings">
      <p className="ps-atlas-note">
        {es
          ? "Líneas de ejemplo, no una captura. Se encienden cuando el intercambio llega a ese momento."
          : "Example lines, not a capture. They light up when the exchange reaches that moment."}
      </p>
      {present.map((landing) => (
        <LandingButton key={landing.log + landing.line} es={es} landing={landing} hot={time >= landing.t && landing.t === currentT} on={time >= landing.t} emphasized={log !== "all" && landing.log === log} onSeek={onSeek} />
      ))}
      {missing.length > 0 && <p className="ps-kicker ps-miss-label">{es ? "No aparece aquí" : "Does not appear here"}</p>}
      {missing.map((landing) => (
        <LandingButton key={"miss-" + landing.log} es={es} landing={landing} hot={false} on={false} emphasized={false} onSeek={onSeek} />
      ))}
    </div>
  );
}

function LandingButton({
  es,
  landing,
  hot,
  on,
  emphasized,
  onSeek,
}: {
  es: boolean;
  landing: LogLanding;
  hot: boolean;
  on: boolean;
  emphasized: boolean;
  onSeek: (time: number) => void;
}) {
  const source = LOG_SOURCES.find((item) => item.id === landing.log)!;
  const className = ["ps-land", landing.present ? "" : "miss", on ? "on" : "", hot ? "hot" : "", emphasized ? "focus" : ""].filter(Boolean).join(" ");
  return (
    <button type="button" className={className} onClick={() => landing.present && onSeek(landing.t)} disabled={!landing.present}>
      <span className="ps-land-top">
        <b>{es ? source.nameEs : source.name}</b>
        {landing.present && <span className="ps-mono">{landing.t.toFixed(0)}s</span>}
      </span>
      {landing.present && <code>{landing.line}</code>}
      <span>{es ? landing.seesEs : landing.sees}</span>
    </button>
  );
}
