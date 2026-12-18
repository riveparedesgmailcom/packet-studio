import { useEffect, useState } from "react";
import type { Level } from "../../packet/levels";
import { paintFrame } from "../../packet/paint";
import { webvtt } from "../../packet/subtitles";
import type { Scenario } from "../../packet/types";

function mimeType(): string | null {
  if (typeof MediaRecorder === "undefined") return null;
  if (MediaRecorder.isTypeSupported("video/webm;codecs=vp8")) return "video/webm;codecs=vp8";
  if (MediaRecorder.isTypeSupported("video/webm")) return "video/webm";
  return null;
}

export function RecordClip({ scenario, level, es }: { scenario: Scenario; level: Level; es: boolean }) {
  const [busy, setBusy] = useState(false);
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [aspect, setAspect] = useState<"16:9" | "9:16">("16:9");
  const [mime, setMime] = useState<string | null>(null);

  useEffect(() => {
    setMime(mimeType());
  }, []);

  const downloadVtt = () => {
    const blob = new Blob([webvtt(scenario, level, es)], { type: "text/vtt" });
    const href = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = href;
    link.download = `${scenario.id}.vtt`;
    link.click();
    URL.revokeObjectURL(href);
  };

  const record = async () => {
    if (!mime) return;
    setBusy(true);
    setError(null);
    try {
      const width = aspect === "9:16" ? 720 : 1280;
      const height = aspect === "9:16" ? 1280 : 720;
      const canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("canvas");
      const stream = canvas.captureStream(12);
      const recorder = new MediaRecorder(stream, { mimeType: mime });
      const chunks: Blob[] = [];
      recorder.ondataavailable = (event) => {
        if (event.data.size > 0) chunks.push(event.data);
      };
      const stopped = new Promise<void>((resolve) => {
        recorder.onstop = () => resolve();
      });
      recorder.start(250);
      const fps = 12;
      const speed = 4;
      const span = Math.min(scenario.duration, 16);
      const frames = Math.ceil((span / speed) * fps);
      for (let i = 0; i <= frames; i += 1) {
        paintFrame(ctx, scenario, Math.min(scenario.duration, (i / fps) * speed), level, es, width, height);
        await new Promise((resolve) => setTimeout(resolve, 1000 / fps));
      }
      recorder.stop();
      await stopped;
      const blob = new Blob(chunks, { type: "video/webm" });
      if (blob.size < 800) throw new Error("empty");
      if (url) URL.revokeObjectURL(url);
      setUrl(URL.createObjectURL(blob));
    } catch {
      setError(es ? "No se pudo grabar el WebM." : "Could not record WebM.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button type="button" className="rounded-md bg-surface px-3 py-2 text-sm" onClick={downloadVtt}>
        {es ? "Subtítulos" : "Subtitles"}
      </button>
      {mime && (
        <>
          <button
            type="button"
            className="rounded-md bg-surface px-2 py-2 text-sm"
            onClick={() => setAspect((value) => (value === "16:9" ? "9:16" : "16:9"))}
          >
            {aspect}
          </button>
          <button type="button" className="rounded-md bg-surface-2 px-3 py-2 text-sm" disabled={busy} onClick={() => void record()}>
            {busy ? (es ? "Grabando…" : "Recording…") : es ? "WebM 16s" : "WebM 16s"}
          </button>
        </>
      )}
      {error && <span className="text-xs text-warning">{error}</span>}
      {url && (
        <video className="h-16 max-w-40 rounded border border-line" src={url} controls playsInline aria-label="Recorded lesson" />
      )}
    </div>
  );
}
