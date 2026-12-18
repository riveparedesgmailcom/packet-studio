import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SCALE_MAX, SCALE_MIN, clampScale, stepScale } from "./viewport.ts";

describe("viewport", () => {
  it("keeps the topology scale inside the usable range", () => {
    assert.equal(clampScale(0), SCALE_MIN);
    assert.equal(clampScale(9), SCALE_MAX);
    assert.equal(clampScale(Number.NaN), 1);
    assert.equal(stepScale(SCALE_MAX, 1), SCALE_MAX);
    assert.equal(stepScale(SCALE_MIN, -1), SCALE_MIN);
    assert.ok(stepScale(1, 1) > 1);
    assert.ok(stepScale(1, -1) < 1);
  });
});
