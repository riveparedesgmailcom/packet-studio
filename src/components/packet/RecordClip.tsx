import { useEffect, useRef, useState } from "react";
import type { PlaybackClock } from "../../packet/clock";
import { alignImportedAudio, exportWindow, frameCount, invalidExportRange, narrationScript, type ExportScope } from "../../packet/export-plan";
import type { Level } from "../../packet/levels";
import { explanation } from "../../packet/levels";
import { preparePaint, paintFrame } from "../../packet/paint";
import { activeBeat } from "../../packet/timeline";
import { webvtt } from "../../packet/subtitles";
import type { Scenario } from "../../packet/types";

const RESOLUTIONS = [
  { id: "1280x720", width: 1280, height: 720 },
  { id: "1920x1080", width: 1920, height: 1080 },
  { id: "1080x1920", width: 1080, height: 1920 },
  { id: "3840x2160", width: 3840, height: 2160 },
] as const;

const RATES = [24, 30, 60] as const;
const SPEEDS = [0.5, 1, 2, 4] as const;

interface Encoded {
  id: "webm" | "mp4";
  mime: string;
  extension: string;
}

function supportedEncodings(): Encoded[] {
  if (typeof MediaRecorder === "undefined") return [];
  const found: Encoded[] = [];
  if (MediaRecorder.isTypeSupported("video/webm;codecs=vp8")) {
    found.push({ id: "webm", mime: "video/webm;codecs=vp8", extension: "webm" });
  } else if (MediaRecorder.isTypeSupported("video/webm")) {
    found.push({ id: "webm", mime: "video/webm", extension: "webm" });
  }
  if (MediaRecorder.isTypeSupported("video/mp4")) {
    found.push({ id: "mp4", mime: "video/mp4", extension: "mp4" });
  }
  return found;
}

function downloadText(name: string, body: string, type: string) {
  const href = URL.createObjectURL(new Blob([body], { type }));
  const link = document.createElement("a");
  link.href = href;
  link.download = name;
  link.click();
  URL.revokeObjectURL(href);
}

export function RecordClip({
  scenario,
  level,
  es,
  playing,
  clock,
}: {
  scenario: Scenario;
  level: Level;
  es: boolean;
  playing: boolean;
  clock: PlaybackClock;
}) {
  const [ready, setReady] = useState<Encoded[]>([]);
  const [scope, setScope] = useState<ExportScope>("lesson");
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(1);
  const [fps, setFps] = useState<(typeof RATES)[number]>(30);
  const [resolution, setResolution] = useState<(typeof RESOLUTIONS)[number]["id"]>("1920x1080");
  const [encoding, setEncoding] = useState<"webm" | "mp4">("webm");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [url, setUrl] = useState<string | null>(null);
  const [fileName, setFileName] = useState("lesson.webm");
  const [error, setError] = useState<string | null>(null);
  const [audioNote, setAudioNote] = useState<string | null>(null);
  const [narrate, setNarrate] = useState(false);
  const [rate, setRate] = useState(1);
  const [volume, setVolume] = useState(1);
  const [voice, setVoice] = useState("");
  const [voices, setVoices] = useState<SpeechSynthesisVoice[]>([]);
  const cancelRef = useRef(false);
  const audioRef = useRef<AudioBuffer | null>(null);
  const spoken = useRef("");

  useEffect(() => {
    setReady(supportedEncodings());
  }, []);

  useEffect(() => {
    if (typeof speechSynthesis === "undefined") return;
    const load = () => setVoices(speechSynthesis.getVoices());
    load();
    speechSynthesis.addEventListener("voiceschanged", load);
    return () => speechSynthesis.removeEventListener("voiceschanged", load);
  }, []);

  useEffect(() => {
    if (typeof speechSynthesis === "undefined") return;
    if (!narrate || !playing) {
      speechSynthesis.cancel();
      spoken.current = "";
      return;
    }
    const tick = () => {
      const beat = activeBeat(scenario.beats, clock.getTime());
      if (!beat) return;
      const key = `${beat.t}:${level}:${es ? "es" : "en"}`;
      if (spoken.current === key) return;
      spoken.current = key;
      const utterance = new SpeechSynthesisUtterance(explanation(beat, level, es));
      utterance.lang = es ? "es-ES" : "en-US";
      utterance.rate = rate;
      utterance.volume = volume;
      const match = voices.find((item) => item.name === voice);
      if (match) utterance.voice = match;
      speechSynthesis.cancel();
      speechSynthesis.speak(utterance);
    };
    tick();
    return clock.subscribe(tick);
  }, [narrate, playing, clock, scenario, level, es, rate, volume, voice, voices]);

  const record = async () => {
    const chosen = ready.find((item) => item.id === encoding) ?? ready[0];
    if (!chosen) return;
    const size = RESOLUTIONS.find((item) => item.id === resolution) ?? RESOLUTIONS[1]!;
    const now = clock.getTime();
    const requestedStart = Math.max(0, now - 2);
    const requestedEnd = Math.min(scenario.duration, now + 8);
    if (scope === "range") {
      const problem = invalidExportRange(scenario.duration, requestedStart, requestedEnd);
      if (problem) {
        setError(problem);
        return;
      }
    }
    const span = exportWindow(scenario, {
      scope,
      stage: activeBeat(scenario.beats, now)?.stage,
      rangeStart: requestedStart,
      rangeEnd: requestedEnd,
      speed,
      fps,
    });
    if (url) URL.revokeObjectURL(url);
    setUrl(null);
    setAudioNote(null);
    setBusy(true);
    setError(null);
    setProgress(0);
    cancelRef.current = false;
    let recorder: MediaRecorder | null = null;
    let audioCtx: AudioContext | null = null;
    let stream: MediaStream | null = null;
    let source: AudioBufferSourceNode | null = null;
    try {
      await preparePaint();
      const canvas = document.createElement("canvas");
      canvas.width = size.width;
      canvas.height = size.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("canvas");
      const canvasStream = canvas.captureStream(fps);
      const tracks = [...canvasStream.getVideoTracks()];
      let mixedAudio = false;
      let audioShort = false;
      const buffer = audioRef.current;
      const aligned = buffer ? alignImportedAudio(span, speed, buffer.duration) : null;
      if (buffer && aligned?.ok) {
        audioCtx = new AudioContext();
        if (audioCtx.state === "suspended") await audioCtx.resume();
        const dest = audioCtx.createMediaStreamDestination();
        source = audioCtx.createBufferSource();
        source.buffer = buffer;
        source.playbackRate.value = aligned.align.rate;
        source.connect(dest);
        if (dest.stream.getAudioTracks().length > 0) {
          tracks.push(...dest.stream.getAudioTracks());
          mixedAudio = true;
          audioShort = aligned.align.consumed + 0.05 < span.end - span.start;
        }
      }
      stream = new MediaStream(tracks);
      recorder = new MediaRecorder(stream, { mimeType: chosen.mime });
      const chunks: Blob[] = [];
      recorder.ondataavailable = (event) => {
        if (event.data.size > 0) chunks.push(event.data);
      };
      const stopped = new Promise<void>((resolve) => {
        recorder!.onstop = () => resolve();
      });
      recorder.start(200);
      if (source && aligned?.ok) source.start(0, aligned.align.offset);
      const frames = frameCount(span, fps, speed);
      const origin = performance.now();
      let shown = -1;
      for (let i = 0; i <= frames; i += 1) {
        if (cancelRef.current) break;
        const t = Math.min(span.end, span.start + (i / fps) * speed);
        paintFrame(ctx, scenario, t, level, es, size.width, size.height);
        const next = Math.round((i / frames) * 100);
        if (next !== shown) {
          shown = next;
          setProgress(next);
        }
        const due = origin + ((i + 1) * 1000) / fps;
        const wait = due - performance.now();
        if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
      }
      if (source) {
        try {
          source.stop();
        } catch {
          /* already ended */
        }
      }
      recorder.stop();
      await stopped;
      if (cancelRef.current) {
        setProgress(0);
        return;
      }
      const blob = new Blob(chunks, { type: chosen.mime });
      if (blob.size < 800) throw new Error("empty");
      const name = `${scenario.id}.${chosen.extension}`;
      setFileName(name);
      setUrl(URL.createObjectURL(blob));
      setAudioNote(
        mixedAudio
          ? audioShort
            ? es
              ? "El audio importado es más corto que este tramo y termina antes. El inicio y la velocidad sí coinciden."
              : "The imported audio is shorter than this export, so it ends early. Its start and speed still match."
            : aligned && !aligned.ok
              ? es
                ? aligned.reason
                : aligned.reason
            : es
              ? "El archivo incluye el audio importado. Empieza en el tiempo de la lección y usa la velocidad de exportación."
              : "The file includes the imported audio. It starts at this lesson time and plays at the export speed."
          : aligned && !aligned.ok
            ? aligned.reason
            : es
              ? "El archivo no tiene pista de audio. Importe un archivo o use la narración en vivo."
              : "The file has no audio track. Import a file, or use live narration.",
      );
    } catch {
      setError(
        es
          ? "No se pudo exportar en esa resolución o formato."
          : "Could not export at that resolution or format.",
      );
    } finally {
      if (recorder && recorder.state !== "inactive") recorder.stop();
      stream?.getTracks().forEach((track) => track.stop());
      void audioCtx?.close();
      setBusy(false);
    }
  };

  const onAudio = async (file: File | undefined) => {
    if (!file) {
      audioRef.current = null;
      return;
    }
    const ctx = new AudioContext();
    try {
      audioRef.current = await ctx.decodeAudioData(await file.arrayBuffer());
      setAudioNote(es ? `Audio listo: ${file.name}` : `Audio ready: ${file.name}`);
    } catch {
      audioRef.current = null;
      setError(es ? "No se pudo leer ese audio." : "Could not read that audio file.");
    } finally {
      void ctx.close();
    }
  };

  const mp4 = ready.some((item) => item.id === "mp4");

  return (
    <div className="ps-export">
        <div className="flex flex-wrap gap-2">
          <button type="button" className="ps-ghost" onClick={() => {
            const now = clock.getTime();
            const span = exportWindow(scenario, {
              scope,
              stage: activeBeat(scenario.beats, now)?.stage,
              rangeStart: Math.max(0, now - 2),
              rangeEnd: Math.min(scenario.duration, now + 8),
              speed,
              fps,
            });
            const track = webvtt(scenario, level, es, { start: span.start, end: span.end, speed });
            downloadText(`${scenario.id}.vtt`, track, "text/vtt");
          }}>
            {es ? "Subtítulos" : "Subtitles"}
          </button>
          <button type="button" className="rounded-md bg-bg px-2 py-1 text-xs" onClick={() => downloadText(`${scenario.id}-narration.txt`, narrationScript(scenario, level, es), "text/plain")}>
            {es ? "Guion" : "Script"}
          </button>
        </div>
        <label className="flex items-center gap-2 text-xs text-muted">
          <input type="checkbox" checked={narrate} onChange={(event) => setNarrate(event.target.checked)} />
          {es ? "Narración en vivo" : "Live narration"}
        </label>
        {narrate && (
          <div className="flex flex-wrap gap-2">
            <select value={voice} onChange={(event) => setVoice(event.target.value)} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Voice">
              <option value="">{es ? "Voz del sistema" : "System voice"}</option>
              {voices.map((item) => (
                <option key={item.name} value={item.name}>
                  {item.name}
                </option>
              ))}
            </select>
            <select value={rate} onChange={(event) => setRate(Number(event.target.value))} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Speaking rate">
              <option value={0.8}>0.8×</option>
              <option value={1}>1×</option>
              <option value={1.2}>1.2×</option>
            </select>
            <input type="range" min={0} max={1} step={0.1} value={volume} onChange={(event) => setVolume(Number(event.target.value))} aria-label="Narration volume" />
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          <select value={scope} onChange={(event) => setScope(event.target.value as ExportScope)} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Export scope">
            <option value="lesson">{es ? "Lección completa" : "Full lesson"}</option>
            <option value="stage">{es ? "Etapa actual" : "Current stage"}</option>
            <option value="range">{es ? "Tramo cercano" : "Nearby range"}</option>
          </select>
          <select value={speed} onChange={(event) => setSpeed(Number(event.target.value) as (typeof SPEEDS)[number])} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Export speed">
            {SPEEDS.map((value) => (
              <option key={value} value={value}>
                {value}×
              </option>
            ))}
          </select>
          <select value={resolution} onChange={(event) => setResolution(event.target.value as (typeof RESOLUTIONS)[number]["id"])} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Resolution">
            {RESOLUTIONS.map((item) => (
              <option key={item.id} value={item.id}>
                {item.id}
              </option>
            ))}
          </select>
          <select value={fps} onChange={(event) => setFps(Number(event.target.value) as (typeof RATES)[number])} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Frame rate">
            {RATES.map((value) => (
              <option key={value} value={value}>
                {value} fps
              </option>
            ))}
          </select>
          <select value={encoding} onChange={(event) => setEncoding(event.target.value as "webm" | "mp4")} className="rounded-md border border-line bg-bg px-2 py-1 text-xs" aria-label="Format">
            <option value="webm">WebM</option>
            <option value="mp4" disabled={!mp4}>
              MP4{mp4 ? "" : es ? " (no disponible)" : " (unavailable)"}
            </option>
          </select>
        </div>
        <label className="text-xs text-muted">
          {es ? "Audio importado" : "Imported audio"}
          <input
            className="mt-1 block w-full text-xs"
            type="file"
            accept="audio/*"
            aria-label="Import narration audio"
            onChange={(event) => void onAudio(event.target.files?.[0])}
          />
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="rounded-md bg-surface-2 px-3 py-2 text-sm" disabled={busy || ready.length === 0 || (encoding === "mp4" && !mp4)} onClick={() => void record()}>
            {busy ? `${progress}%` : es ? "Grabar" : "Record"}
          </button>
          {busy && (
            <button type="button" className="rounded-md bg-bg px-3 py-2 text-sm" onClick={() => { cancelRef.current = true; }}>
              {es ? "Cancelar" : "Cancel"}
            </button>
          )}
          {url && (
            <a className="rounded-md bg-bg px-3 py-2 text-sm" href={url} download={fileName}>
              {es ? "Descargar" : "Download"} {fileName.endsWith(".mp4") ? "MP4" : "WebM"}
            </a>
          )}
        </div>
        {busy && <progress className="w-full" max={100} value={progress} aria-label="Export progress" />}
        {error && <p className="text-xs text-warning">{error}</p>}
        {audioNote && <p className="text-xs text-muted">{audioNote}</p>}
        {url && <video className="max-h-40 w-full rounded border border-line" src={url} controls playsInline aria-label="Exported lesson" />}
        {!mp4 && <p className="text-xs text-muted">{es ? "Este navegador no codifica MP4. El archivo no se renombra." : "This browser cannot encode MP4. WebM is not renamed."}</p>}
    </div>
  );
}
