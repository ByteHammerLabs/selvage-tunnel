import { readFileSync } from "node:fs";
import { Buffer } from "node:buffer";
import { describe, expect, it } from "vitest";
import {
  cloudflareReason,
  decodeDataFrame,
  encodeDataFrame,
  isValidProfile,
  isValidRoute,
  parseTarget,
  retryDelayMs,
  retryableStatus,
  routeForSni,
  statusMessage,
} from "../src/index.js";

function vector<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`../../../spec/vectors/${name}`, import.meta.url), "utf8")) as T;
}

describe("names", () => {
  const names = vector<{
    route: { value: string; valid: boolean }[];
    profile: { value: string; valid: boolean }[];
    target: { value: string; valid: boolean }[];
  }>("names.json");
  it("route vectors", () => {
    for (const entry of names.route) expect(isValidRoute(entry.value), entry.value).toBe(entry.valid);
  });
  it("profile vectors", () => {
    for (const entry of names.profile) expect(isValidProfile(entry.value), entry.value).toBe(entry.valid);
  });
  it("target vectors", () => {
    for (const entry of names.target) expect(parseTarget(entry.value) !== null, entry.value).toBe(entry.valid);
  });
});

describe("routes", () => {
  const routes = vector<{ hostname: string; sni: string; route: string | null }[]>("routes.json");
  it("sni vectors", () => {
    for (const entry of routes) expect(routeForSni(entry.sni, entry.hostname), `${entry.sni} / ${entry.hostname}`).toBe(entry.route);
  });
});

describe("frames", () => {
  const frames = vector<{ conn: number; payload: string; frame: string }[]>("frames.json");
  it("encode/decode vectors", () => {
    for (const entry of frames) {
      const payload = Buffer.from(entry.payload, "hex");
      const encoded = encodeDataFrame(entry.conn, payload);
      expect(Buffer.from(encoded).toString("hex")).toBe(entry.frame);
      const decoded = decodeDataFrame(encoded);
      expect(decoded.conn).toBe(entry.conn);
      expect(Buffer.from(decoded.payload).toString("hex")).toBe(entry.payload);
    }
  });
});

describe("api retry", () => {
  const retry = vector<{
    delays: { attempt: number; retry_after?: string; min_ms: number; max_ms: number }[];
    statuses: { status: number; idempotent: boolean; once: boolean }[];
    messages: { status: number; body?: string; message: string }[];
  }>("api-retry.json");
  it("status vectors", () => {
    for (const entry of retry.statuses) {
      expect(retryableStatus(entry.status, "idempotent"), `${entry.status} idempotent`).toBe(entry.idempotent);
      expect(retryableStatus(entry.status, "once"), `${entry.status} once`).toBe(entry.once);
    }
  });
  it("delay vectors", () => {
    for (const entry of retry.delays) {
      expect(retryDelayMs(entry.attempt, entry.retry_after), `attempt ${entry.attempt}`).toEqual([entry.min_ms, entry.max_ms]);
    }
  });
  it("message vectors", () => {
    for (const entry of retry.messages) {
      expect(statusMessage(entry.status, entry.body ?? "")).toBe(entry.message);
      if (entry.status >= 520 && entry.status <= 527) expect(cloudflareReason(entry.status)).toBeDefined();
    }
  });
});
