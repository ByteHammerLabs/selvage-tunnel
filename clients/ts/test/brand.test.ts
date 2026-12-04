import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { loadBrand, renderBrand } from "../src/brand.js";

const upstream = JSON.parse(readFileSync(new URL("../../../internal/testconfig/upstream.json", import.meta.url), "utf8"));

describe("brand config", () => {
  test("default profile comes from the shared brand config", () => {
    const brand = loadBrand({});
    expect(brand.name).toBe("selvage-tunnel");
    expect(brand.envPrefix).toBe("SELVAGE");
    expect(brand.protocol.bridgeSubprotocol).toBe(upstream.protocol.bridge_subprotocol);
    expect(renderBrand(brand.noApiError, brand)).toContain("SELVAGE_API");
  });

  test("BRAND_PROFILE selects the upstream profile", () => {
    const brand = loadBrand({ BRAND_PROFILE: upstream.brand.upstream.name });
    expect(brand.name).toBe(upstream.brand.upstream.name);
    expect(brand.envPrefix).toBe(upstream.brand.upstream.env_prefix);
    expect(brand.defaultApi).toBe(upstream.brand.upstream.default_api);
  });

  test("unknown profile is rejected", () => {
    expect(() => loadBrand({ BRAND_PROFILE: "missing" })).toThrow("brand profile 'missing' not found");
  });
});
