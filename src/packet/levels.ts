import type { Beat } from "./types.ts";

export type Level = "beginner" | "intermediate" | "advanced";

function firstSentence(text: string): string {
  const match = text.match(/^[\s\S]*?[.!?](?:\s|$)/);
  return (match?.[0] ?? text).trim();
}

/** Beginner, intermediate, and advanced are never the same string. */
export function explanation(beat: Beat, level: Level, es: boolean): string {
  const body = es ? beat.bodyEs : beat.body;
  if (level === "advanced") {
    const custom = es ? beat.advancedEs : beat.advanced;
    if (custom && custom !== body) return custom;
    return es
      ? `${body} Límite técnico: el dibujo no es una captura, no muestra campos reales y no es un procedimiento.`
      : `${body} Technical limit: the drawing is not a capture, does not show real fields, and is not a procedure.`;
  }
  if (level === "beginner") {
    const custom = es ? beat.beginnerEs : beat.beginner;
    if (custom && custom !== body) return custom;
    const sentence = firstSentence(body);
    return es
      ? `Idea principal: ${sentence} El dibujo es un modelo, no una captura.`
      : `Main idea: ${sentence} The picture is a model, not a capture.`;
  }
  return body;
}
