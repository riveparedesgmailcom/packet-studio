import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { NET_TERMS } from "./net-terms.ts";
import { motionOf, termScenario } from "./term-motion.ts";
import { validateScenario } from "./templates.ts";

describe("term motions", () => {
  it("gives every term a short conceptual motion", () => {
    const seen = new Set<string>();
    for (const term of NET_TERMS) {
      const scene = termScenario(term);
      assert.equal(seen.has(scene.id), false);
      seen.add(scene.id);
      assert.equal(scene.confidence, "conceptual");
      assert.equal(scene.animationMode, "conceptual");
      assert.equal(scene.packets.length, 3);
      assert.deepEqual(validateScenario(scene), []);
      assert.ok(motionOf(term.id));
      for (const packet of scene.packets) {
        assert.equal(packet.protocol, "Conceptual");
        assert.match(packet.label, new RegExp(term.term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
      }
    }
  });
});
