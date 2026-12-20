import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { LOG_SOURCES, PROTOCOLS, assertAtlas, protocolScenario, protocolsForLog } from "./protocol-atlas.ts";
import { shortestPath } from "./routing.ts";
import { validateScenario } from "./templates.ts";

describe("protocol atlas", () => {
  it("puts every protocol on at least one real log and every log has protocols", () => {
    assert.deepEqual(assertAtlas(), []);
    assert.ok(protocolsForLog("firewall").some((entry) => entry.id === "dns"));
    assert.ok(protocolsForLog("dns").some((entry) => entry.id === "dns"));
    assert.equal(protocolsForLog("web").some((entry) => entry.id === "tls"), false);
  });

  it("builds a playable normal exchange for protocols that had no lesson yet", () => {
    for (const entry of PROTOCOLS) {
      if (entry.scenarioId) continue;
      const scenario = protocolScenario(entry.id);
      assert.ok(scenario);
      assert.deepEqual(validateScenario(scenario!), []);
      assert.equal(scenario!.packets.some((packet) => packet.protocol === "Conceptual"), false);
    }
  });

  it("draws the packet leaving the computer, then the gateway, then the SD-WAN", () => {
    const dns = protocolScenario("dns");
    assert.ok(dns);
    assert.deepEqual(
      dns!.devices.map((device) => device.id),
      ["app", "stack", "nic", "switch", "gateway", "inet", "mpls", "hub", "service"],
    );
    assert.deepEqual(shortestPath(dns!.links, "app", "service"), ["app", "stack", "nic", "switch", "gateway", "inet", "hub", "service"]);
    assert.deepEqual(shortestPath(dns!.links, "gateway", "hub"), ["gateway", "inet", "hub"]);
    assert.ok(dns!.links.some(([a, b]) => a === "gateway" && b === "mpls"));
    for (const packet of dns!.packets) {
      assert.notEqual(packet.from, packet.to);
      assert.ok(packet.from === "app" || packet.to === "app");
    }
    const arp = protocolScenario("arp");
    assert.ok(arp);
    assert.deepEqual(shortestPath(arp!.links, arp!.packets[0]!.from, arp!.packets[0]!.to), ["app", "stack", "nic", "switch", "lan"]);
    const dhcp = protocolScenario("dhcp");
    assert.deepEqual(shortestPath(dhcp!.links, dhcp!.packets[0]!.from, dhcp!.packets[0]!.to), ["app", "stack", "nic", "switch", "gateway"]);
    for (const entry of PROTOCOLS) {
      const scenario = protocolScenario(entry.id);
      assert.ok(scenario);
      const ids = new Set(scenario!.devices.map((device) => device.id));
      assert.ok(ids.has("app") && ids.has("stack") && ids.has("nic") && ids.has("gateway"));
      for (const packet of scenario!.packets) {
        assert.ok(ids.has(packet.from), packet.id);
        assert.ok(ids.has(packet.to), packet.id);
        assert.notEqual(packet.from, packet.to);
        const path = shortestPath(scenario!.links, packet.from, packet.to);
        assert.ok(path);
        if (packet.from === "app" || packet.to === "app") {
          assert.ok(path!.includes("stack") && path!.includes("nic") && path!.includes("switch"));
        }
      }
    }
    assert.deepEqual(validateScenario(protocolScenario("rdp")!), []);
  });

  it("does not hide a name inside a plain firewall line", () => {
    const firewall = PROTOCOLS.find((entry) => entry.id === "dns")!.landings.find((landing) => landing.log === "firewall")!;
    assert.equal(firewall.present, true);
    assert.equal(firewall.line.includes("lab.example"), false);
    assert.match(firewall.sees, /not the name/i);
    assert.equal(LOG_SOURCES.length >= 8, true);
  });
});
