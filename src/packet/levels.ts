import { evidencePrompt } from "./guide.ts";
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
    return body + " " + evidencePrompt(beat, es);
  }
  if (level === "beginner") {
    const custom = es ? beat.beginnerEs : beat.beginner;
    if (custom && custom !== body) return custom;
    // Product/version metadata can be identical in both languages.
    const lead = firstSentence(body);
    const sentence = lead.includes(" · ") && body.length > lead.length
      ? firstSentence(body.slice(lead.length).trim()) : lead;
    if (sentence !== body && ![beat.body,beat.bodyEs].every(value=>value.includes(sentence))) return sentence;
    return (es ? "En breve · " : "In brief · ") + sentence;
  }
  return body;
}
