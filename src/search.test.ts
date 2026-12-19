import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { resolveQuery } from "./search.ts";

describe("resolveQuery", () => {
  it("maps the reviewed CVEs exactly", () => {
    assert.deepEqual(resolveQuery("CVE-2017-0144"), { kind: "scenario", id: "eternalblue" });
    assert.deepEqual(resolveQuery("cve-2014-0160"), { kind: "scenario", id: "heartbleed" });
    assert.deepEqual(resolveQuery("CVE-2021-44228"), { kind: "scenario", id: "log4shell" });
  });

  it("does not treat a longer identifier as a shorter CVE", () => {
    const extra = resolveQuery("CVE-2021-442280");
    assert.equal(extra.kind, "cve-library-miss");
    if (extra.kind === "cve-library-miss") assert.equal(extra.cveId, "CVE-2021-442280");

    const padded = resolveQuery("CVE-2014-01600");
    assert.equal(padded.kind, "cve-library-miss");
    if (padded.kind === "cve-library-miss") assert.equal(padded.cveId, "CVE-2014-01600");
  });

  it("rejects malformed CVE text instead of guessing", () => {
    assert.equal(resolveQuery("CVE-2021-44228-extra").kind, "invalid-cve");
    assert.equal(resolveQuery("CVE-14-160").kind, "invalid-cve");
  });

  it("keeps SSH off the TCP lesson", () => {
    assert.deepEqual(resolveQuery("SSH handshake"), { kind: "scenario", id: "ssh" });
    assert.deepEqual(resolveQuery("tcp handshake"), { kind: "scenario", id: "tcp" });
    const ambiguous = resolveQuery("handshake");
    assert.equal(ambiguous.kind, "ambiguous");
    if (ambiguous.kind === "ambiguous") {
      const ids = ambiguous.options.map((option) => option.id).sort();
      assert.deepEqual(ids, ["ssh", "tcp", "tls"]);
    }
  });

  it("maps Kerberos and does not fall through to TCP", () => {
    assert.deepEqual(resolveQuery("Kerberos"), { kind: "scenario", id: "kerberos" });
  });

  it("does not silently substitute TCP for an unknown phrase", () => {
    const miss = resolveQuery("printnightmare");
    assert.equal(miss.kind, "unsupported");
  });

  it("finds a CVE mentioned inside a sentence", () => {
    assert.deepEqual(resolveQuery("explain CVE-2014-0160 please"), { kind: "scenario", id: "heartbleed" });
  });
});
