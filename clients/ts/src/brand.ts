import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface BrandProtocol {
  bridgeSubprotocol: string;
}

export interface BrandProfile {
  name: string;
  displayName: string;
  sdkUserAgent: string;
  envPrefix: string;
  storageDir: string;
  defaultApi: string;
  noApiError: string;
}

export interface Brand extends BrandProfile {
  protocol: BrandProtocol;
}

interface RawBrandProtocol {
  bridge_subprotocol: string;
}

interface RawBrandProfile {
  name: string;
  display_name: string;
  sdk_user_agent: string;
  env_prefix: string;
  storage_dir: string;
  default_api: string;
  no_api_error: string;
}

interface RawBrandConfig {
  default_profile: string;
  protocol: RawBrandProtocol;
  profiles: Record<string, RawBrandProfile>;
}

function defaultConfigPath(): string {
  // Source layout: clients/ts/src/brand.ts -> <repo>/config/brand.json.
  // Built layout: clients/ts/dist/src/brand.js -> clients/ts/dist/brand.json
  // (copied by the package build script).
  const candidates = [
    new URL("../../../config/brand.json", import.meta.url),
    new URL("../brand.json", import.meta.url),
  ];
  for (const candidate of candidates) {
    const path = fileURLToPath(candidate);
    if (existsSync(path)) {
      return path;
    }
  }
  throw new Error("brand config config/brand.json not found");
}

function loadConfig(env: NodeJS.ProcessEnv): RawBrandConfig {
  const path = env.BRAND_FILE && env.BRAND_FILE.length > 0
    ? env.BRAND_FILE
    : defaultConfigPath();
  return JSON.parse(readFileSync(path, "utf8")) as RawBrandConfig;
}

export function loadBrand(env: NodeJS.ProcessEnv = process.env): Brand {
  const config = loadConfig(env);
  const profileName = env.BRAND_PROFILE || config.default_profile;
  const profile = config.profiles[profileName];
  if (profile === undefined) {
    throw new Error(`brand profile '${profileName}' not found`);
  }
  return {
    name: profile.name,
    displayName: profile.display_name,
    sdkUserAgent: profile.sdk_user_agent,
    envPrefix: profile.env_prefix,
    storageDir: profile.storage_dir,
    defaultApi: profile.default_api,
    noApiError: profile.no_api_error,
    protocol: { bridgeSubprotocol: config.protocol.bridge_subprotocol },
  };
}

export function renderBrand(template: string, brand: Brand): string {
  return template
    .replaceAll("{name}", brand.name)
    .replaceAll("{display_name}", brand.displayName)
    .replaceAll("{env_prefix}", brand.envPrefix);
}
