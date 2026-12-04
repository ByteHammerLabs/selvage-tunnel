import { readFileSync } from "node:fs";
import { Buffer } from "node:buffer";
import { describe, expect, it } from "vitest";
import {
  decodeClientMessage,
  decodeServerMessage,
  encodeClientMessage,
  isValidRoute,
  parsePeer,
  parseRoute,
  parseTarget,
  proxyHeader,
  routeToJSON,
  validateRoute,
} from "../src/index.js";

function vector<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`../../../spec/vectors/${name}`, import.meta.url), "utf8")) as T;
}

describe("control messages", () => {
  const control = vector<{
    client: unknown[];
    server: unknown[];
    ignored: unknown[];
    invalid: unknown[];
  }>("control.json");
  it("client vectors", () => {
    for (const message of control.client) {
      const decoded = decodeClientMessage(message);
      expect(JSON.parse(encodeClientMessage(decoded))).toEqual(decoded);
    }
  });
  it("server vectors", () => {
    for (const message of control.server) expect(decodeServerMessage(message)).not.toBeNull();
  });
  it("ignores unknown server types", () => {
    for (const message of control.ignored) expect(decodeServerMessage(message)).toBeNull();
  });
  it("rejects malformed known messages", () => {
    for (const message of control.invalid) expect(() => decodeServerMessage(message)).toThrow();
  });
});

describe("routes", () => {
  const options = vector<{
    routes: {
      name: string;
      profile: unknown;
      route?: unknown;
      written?: unknown;
      error?: boolean;
    }[];
  }>("route-options.json");
  it("profile/route/written vectors", () => {
    for (const entry of options.routes) {
      if (entry.error === true) {
        expect(() => validateRoute(entry.name, parseRoute(entry.profile)), `${entry.name} ${JSON.stringify(entry.profile)}`).toThrow();
        continue;
      }
      const route = parseRoute(entry.profile);
      expect(route, entry.name).toEqual(entry.route);
      expect(routeToJSON(route), entry.name).toEqual(entry.written);
      validateRoute(entry.name, route);
    }
  });
  it("accepts the Rust plus-port form", () => {
    expect(parseTarget("a:+1")).toEqual({ host: "a", port: 1 });
    expect(parseTarget("[::1]:+443")).toEqual({ host: "::1", port: 443 });
    expect(parseTarget("a:++1")).toBeNull();
    expect(parseTarget("a:+0")).toBeNull();
  });

  it("route name vectors", () => {
    for (const name of ["@", "api", "my-app2", "-api", "api-", "Api", "a.b", ""]) {
      expect(isValidRoute(name), name).toBe(name === "@" || /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name));
    }
  });
});

describe("proxy protocol", () => {
  const proxy = vector<{
    peers: { peer: string; address: string | null; port: number | null }[];
    headers: { version: "v1" | "v2"; peer: string; sni: string; header: string; text?: string }[];
  }>("proxy-protocol.json");
  it("peer vectors", () => {
    for (const entry of proxy.peers) {
      expect(parsePeer(entry.peer), entry.peer).toEqual(
        entry.address === null ? null : { address: entry.address, port: entry.port },
      );
    }
  });
  it("header vectors", () => {
    for (const entry of proxy.headers) {
      const header = proxyHeader(entry.version, entry.peer, entry.sni);
      expect(Buffer.from(header).toString("hex"), `${entry.version} ${entry.peer}`).toBe(entry.header);
    }
  });
});
