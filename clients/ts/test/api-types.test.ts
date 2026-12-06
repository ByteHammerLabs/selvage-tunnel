import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  apiErrorSchema,
  bindCertificateRequestSchema,
  certificateInfoSchema,
  certificateStateSchema,
  createTunnelResponseSchema,
  tunnelInfoSchema,
  tunnelStateSchema,
} from "../src/index.js";

interface ContractCase {
  name: string;
  response: { status: number; body: unknown };
}

const contract = JSON.parse(
  readFileSync(new URL("../../../internal/api/testdata/worker-contract.json", import.meta.url), "utf8"),
) as { cases: ContractCase[] };
const byName = new Map(contract.cases.map((entry) => [entry.name, entry]));

function body(name: string): unknown {
  const entry = byName.get(name);
  if (entry === undefined) throw new Error(`contract case ${name} is missing`);
  return entry.response.body;
}

describe("API bodies", () => {
  it("parses create response bodies", () => {
    for (const name of ["create", "create without content type", "create with extra fields"]) {
      expect(createTunnelResponseSchema.safeParse(body(name)).success, name).toBe(true);
    }
  });
  it("parses tunnel info bodies", () => {
    for (const name of ["get", "get after bind"]) {
      expect(tunnelInfoSchema.safeParse(body(name)).success, name).toBe(true);
    }
    const bound = tunnelInfoSchema.parse(body("get after bind"));
    expect(bound.certificateId).toBe("cert_*");
    const both = tunnelInfoSchema.parse({
      id: "t",
      hostname: "h",
      state: "online",
      certificateId: "old",
      certificateID: "new",
    });
    expect(both.certificateId).toBe("new");
    expect(tunnelStateSchema.safeParse("offline").success).toBe(true);
    expect(tunnelStateSchema.safeParse("online").success).toBe(true);
    expect(tunnelStateSchema.safeParse("bogus").success).toBe(false);
  });
  it("parses certificate info bodies", () => {
    for (const name of ["bind", "bind again with the same csr", "certificate while issuing"]) {
      expect(certificateInfoSchema.safeParse(body(name)).success, name).toBe(true);
    }
  });
  it("parses every certificate state", () => {
    expect(certificateStateSchema.safeParse({ type: "challenge", token: "t", key: "k" }).success).toBe(true);
    expect(certificateStateSchema.safeParse({ type: "issuing" }).success).toBe(true);
    expect(certificateStateSchema.safeParse({ type: "ready", certificate: "c", chain: "ch", expiry: "x" }).success).toBe(true);
    expect(certificateStateSchema.safeParse({ type: "failed", reason: "r" }).success).toBe(true);
    expect(certificateStateSchema.safeParse({ type: "unknown" }).success).toBe(false);
  });
  it("parses bind requests", () => {
    expect(bindCertificateRequestSchema.safeParse({ csr: "csr" }).success).toBe(true);
    expect(bindCertificateRequestSchema.safeParse({}).success).toBe(false);
  });
  it("parses API error bodies", () => {
    for (const name of ["get without auth", "certificate before bind", "bind with garbage csr", "bind another csr while issuing"]) {
      expect(apiErrorSchema.safeParse(body(name)).success, name).toBe(true);
    }
    // Rust ApiError has #[serde(default)] on message; null is still invalid.
    expect(apiErrorSchema.parse({ _tag: "UnknownError" })).toEqual({ _tag: "UnknownError", message: "" });
    expect(apiErrorSchema.safeParse({ _tag: "UnknownError", message: null }).success).toBe(false);
  });
});
