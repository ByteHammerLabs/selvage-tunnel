import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, SelvageTunnelClientError, Storage, bypassesProxy, makeTransport, proxyFromEnv } from "../src/index.js";
import { loadBrand } from "../src/brand.js";
import { fakeRelay, testIdentity, type FakeRelay } from "./fake-relay.js";
import { httpProxy, type HttpProxy } from "./http-proxy.js";

const PROXY_ENV = [
  "HTTP_PROXY",
  "http_proxy",
  "HTTPS_PROXY",
  "https_proxy",
  "ALL_PROXY",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
];

let identity: Awaited<ReturnType<typeof testIdentity>>;
let relay: FakeRelay;
let proxy: HttpProxy;
let saved: Record<string, string | undefined>;
let root: string;
let store: Storage;
let client: Client | undefined;

beforeEach(async () => {
  saved = Object.fromEntries(PROXY_ENV.map((name) => [name, process.env[name]]));
  for (const name of PROXY_ENV) process.env[name] = "";
  identity = await testIdentity();
  relay = await fakeRelay(identity);
  proxy = await httpProxy();
  root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-proxy-"));
  store = Storage.at(root);
  await store.save("default", identity);
});

afterEach(async () => {
  await client?.dispose();
  client = undefined;
  await relay.stop();
  await proxy.stop();
  await rm(root, { recursive: true, force: true });
  for (const [name, value] of Object.entries(saved)) process.env[name] = value ?? "";
});

const viaName = () => `http://relay.test:${relay.url.port}`;

async function clientFor(api: string, proxyOption?: string): Promise<Client> {
  client = new Client({
    api: new URL(api),
    storage: store,
    sleep: async () => {},
    ...(proxyOption === undefined ? {} : { proxy: proxyOption }),
  });
  return client;
}

describe("bridge proxy", () => {
  test("goes through HTTP_PROXY for ws://", async () => {
    process.env.HTTP_PROXY = proxy.url;
    const active = await clientFor(viaName());
    const connection = await active.connect("default", { api: "127.0.0.1:9" });
    expect(await relay.next()).toBeDefined();
    expect(proxy.connects().map((request) => request.target)).toEqual([`relay.test:${relay.url.port}`, `relay.test:${relay.url.port}`]);
    await connection.close();
  });

  test("goes through ALL_PROXY when no scheme-specific proxy is set", async () => {
    process.env.all_proxy = proxy.url;
    const active = await clientFor(relay.url.href);
    const connection = await active.connect("default", { api: "127.0.0.1:9" });
    expect(proxy.connects().map((request) => request.target)).toEqual([`127.0.0.1:${relay.url.port}`, `127.0.0.1:${relay.url.port}`]);
    await connection.close();
  });

  test("connects directly to hosts NO_PROXY exempts", async () => {
    process.env.HTTP_PROXY = proxy.url;
    process.env.NO_PROXY = "localhost, 127.0.0.1";
    const active = await clientFor(relay.url.href);
    const connection = await active.connect("default", { api: "127.0.0.1:9" });
    expect(proxy.requests).toEqual([]);
    await connection.close();
  });

  test("the proxy option overrides the environment for the API and the bridge", async () => {
    process.env.HTTP_PROXY = "http://127.0.0.1:1";
    const authenticated = proxy.url.replace("http://", "http://user:p%40ss@");
    const active = await clientFor(viaName(), authenticated);
    const connection = await active.connect("default", { api: "127.0.0.1:9" });
    const target = `relay.test:${relay.url.port}`;
    expect(proxy.connects().map((request) => request.target)).toEqual([target, target]);
    const basic = `Basic ${Buffer.from("user:p@ss").toString("base64")}`;
    expect(proxy.requests.every((request) => request.authorization === basic)).toBe(true);
    await connection.close();
  });

  test("an unsupported proxy scheme is rejected without leaking credentials", () => {
    expect(() => new Client({ proxy: "socks5://user:secret@127.0.0.1:1080" })).toThrow(
      "The proxy option uses an unsupported proxy scheme 'socks5'",
    );
    try {
      new Client({ proxy: "socks5://user:secret@127.0.0.1:1080" });
    } catch (error) {
      expect((error as Error).message).not.toContain("secret");
    }
  });

  test("wss:// goes through HTTPS_PROXY", async () => {
    const transport = makeTransport(undefined, {
      HTTPS_PROXY: proxy.url,
      HTTP_PROXY: "http://127.0.0.1:1",
    });
    const socket = transport.webSocket(
      new URL(`wss://relay.test:${relay.url.port}/api/tunnel/demo/connect`),
      [loadBrand().protocol.bridgeSubprotocol],
      {},
    );
    socket.on("error", () => undefined);
    await new Promise<void>((resolve) => {
      socket.on("close", () => resolve());
      socket.on("error", () => resolve());
      setTimeout(resolve, 500);
    });
    socket.terminate();
    expect(proxy.connects().map((request) => request.target)).toEqual([`relay.test:${relay.url.port}`]);
  });
});

describe("proxyFromEnv", () => {
  const wss = new URL("wss://selvage-tunnel.example/api/tunnel/x/connect");
  const ws = new URL("ws://relay.internal:8080/api/tunnel/x/connect");

  test("selects the scheme's proxy, then ALL_PROXY", () => {
    const env = { HTTPS_PROXY: "http://secure:1", HTTP_PROXY: "http://plain:1", ALL_PROXY: "http://all:1" };
    expect(proxyFromEnv(wss, env)?.host).toBe("secure:1");
    expect(proxyFromEnv(ws, env)?.host).toBe("plain:1");
    expect(proxyFromEnv(wss, { HTTP_PROXY: "http://plain:1", all_proxy: "http://all:1" })?.host).toBe("all:1");
    expect(proxyFromEnv(wss, { HTTP_PROXY: "http://plain:1" })).toBeUndefined();
    expect(proxyFromEnv(wss, { https_proxy: "http://lower:1" })?.host).toBe("lower:1");
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "http://upper:1", https_proxy: "http://lower:1" })?.host).toBe("upper:1");
    expect(proxyFromEnv(wss, { HTTPS_PROXY: " ", ALL_PROXY: "http://all:1" })?.host).toBe("all:1");
    expect(proxyFromEnv(wss, {})).toBeUndefined();
  });

  test("takes a proxy without a scheme as http:// and keeps https:// proxies", () => {
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "proxy.corp:3128" })?.href).toBe("http://proxy.corp:3128/");
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "https://proxy.corp" })?.href).toBe("https://proxy.corp/");
  });

  test("rejects unsupported schemes without leaking credentials", () => {
    expect(() => proxyFromEnv(wss, { HTTPS_PROXY: "socks5h://u:secret@proxy:1080" })).toThrow(
      "HTTPS_PROXY uses an unsupported proxy scheme 'socks5h'",
    );
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "socks5://proxy:1080", NO_PROXY: "selvage-tunnel.example" })).toBeUndefined();
  });

  test("honors NO_PROXY, then no_proxy", () => {
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "http://p:1", no_proxy: "selvage-tunnel.example" })).toBeUndefined();
    expect(proxyFromEnv(wss, { HTTPS_PROXY: "http://p:1", NO_PROXY: "other", no_proxy: "selvage-tunnel.example" })).toBeDefined();
  });
});

describe("bypassesProxy", () => {
  const cases: Array<[string, string, boolean]> = [
    ["https://selvage-tunnel.example/", "*", true],
    ["https://selvage-tunnel.example/", "selvage-tunnel.example", true],
    ["https://api.selvage-tunnel.example/", "selvage-tunnel.example", true],
    ["https://api.selvage-tunnel.example/", ".selvage-tunnel.example", true],
    ["https://api.selvage-tunnel.example/", "*.selvage-tunnel.example", true],
    ["https://Selvage-Tunnel.example/", "selvage-tunnel.example", true],
    ["https://notselvage-tunnel.example/", "selvage-tunnel.example", false],
    ["https://selvage-tunnel.example/", "tunnel.xyz", false],
    ["https://selvage-tunnel.example/", "example.com, selvage-tunnel.example", true],
    ["https://selvage-tunnel.example/", "example.com selvage-tunnel.example", true],
    ["https://selvage-tunnel.example/", "selvage-tunnel.example:443", true],
    ["https://selvage-tunnel.example/", "selvage-tunnel.example:8443", false],
    ["http://selvage-tunnel.example:8080/", "selvage-tunnel.example:8080", true],
    ["http://selvage-tunnel.example/", "selvage-tunnel.example:80", true],
    ["http://10.1.2.3/", "10.1.2.3", true],
    ["http://10.1.2.3/", "10.0.0.0/8", true],
    ["http://11.1.2.3/", "10.0.0.0/8", false],
    ["http://10.1.2.3:8080/", "10.1.2.3:8080", true],
    ["http://[::1]:8080/", "::1", true],
    ["http://[::1]:8080/", "[::1]:8080", true],
    ["http://[::1]:8080/", "[::1]:80", false],
    ["http://[0:0::1]/", "::1", true],
    ["http://[fd00::5]/", "fd00::/8", true],
    ["http://127.0.0.1/", "localhost", false],
    ["http://localhost/", "", false],
  ];
  for (const [url, noProxy, expected] of cases) {
    test(`${url} with NO_PROXY=${JSON.stringify(noProxy)}`, () => {
      expect(bypassesProxy(new URL(url), noProxy)).toBe(expected);
    });
  }
});
