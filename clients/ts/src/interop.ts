import "reflect-metadata";
import { Client, Storage } from "./index.js";

import { loadBrand } from "./brand.js";

const brand = loadBrand();
const api = new URL(process.env[`${brand.envPrefix}_API`] ?? "");
const target = process.env[`${brand.envPrefix}_TARGET`] ?? "";
const storageRoot = process.env[`${brand.envPrefix}_STORAGE`] ?? "";
const client = new Client({
  api,
  storage: Storage.at(storageRoot),
  pollIntervalMs: 100,
  certificateTimeoutMs: 30_000,
});

const identity = await client.create("interop");
const tunnel = await client.connect("interop", { api: { target } });
await tunnel.waitForState("connected", 30_000);
tunnel.on("event", (event: unknown) => console.error("EVENT=" + JSON.stringify(event)));
console.log("HOSTNAME=" + identity.hostname);
console.log("READY");

const stop = (): void => {
  tunnel.close();
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
await new Promise(() => {});
