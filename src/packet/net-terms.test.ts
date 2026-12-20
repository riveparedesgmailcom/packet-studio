import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { findTerm, NET_TERMS, TERM_GROUPS, termsInGroup } from "./net-terms.ts";
import { PROTOCOLS } from "./protocol-atlas.ts";

describe("networking terms", () => {
  it("covers every group and only plays a protocol that exists", () => {
    const ids = new Set<string>();
    const protocols = new Set(PROTOCOLS.map((entry) => entry.id));
    for (const group of TERM_GROUPS) assert.ok(termsInGroup(group.id).length >= 4, group.id);
    for (const term of NET_TERMS) {
      assert.equal(ids.has(term.id), false, term.id);
      ids.add(term.id);
      assert.ok(term.term.length > 1 && term.short.length > 20);
      assert.ok(term.termEs.length > 1 && term.shortEs.length > 20);
      if (term.plays) assert.ok(protocols.has(term.plays), term.plays);
      assert.equal(/exploit|password\s*=|%0a/i.test(term.short + term.shortEs), false);
    }
    assert.ok(NET_TERMS.length >= 80);
  });

  it("finds ordinary names without stealing a CVE", () => {
    assert.equal(findTerm("NAT")?.id, "nat");
    assert.equal(findTerm("subnet mask")?.id, "subnet-mask");
    assert.equal(findTerm("CIDR")?.id, "cidr");
    assert.equal(findTerm("MAC")?.id, "mac-address");
    assert.equal(findTerm("CVE-2014-0160"), null);
  });
});
