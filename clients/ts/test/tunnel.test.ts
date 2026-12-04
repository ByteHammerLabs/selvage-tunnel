import "reflect-metadata";
import { strict as assert } from "node:assert";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import type * as Tls from "node:tls";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import type { ClientEvent } from "../src/index.js";
import { Client, SelvageTunnelClientError, Storage, publicUrl } from "../src/index.js";
import { proxyHeader } from "../src/protocol/proxy.js";
import {
  HOSTNAME,
  echoServer,
  fakeRelay,
  recordingServer,
  renewedCertificate,
  testIdentity,
  type FakeRelay,
} from "./fake-relay.js";

let identity: Awaited<ReturnType<typeof testIdentity>>;
let relay: FakeRelay;
let echo: Awaited<ReturnType<typeof echoServer>>;
let client: Client;
let store: Storage;
let root: string;

beforeEach(async () => {
  identity = await testIdentity();
  relay = await fakeRelay(identity);
  echo = await echoServer();
  root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-tunnel-"));
  store = Storage.at(root);
  await store.save("default", identity);
  client = new Client({ api: relay.url, storage: store, pollIntervalMs: 1 });
});

afterEach(async () => {
  await client.dispose();
  await relay.stop();
  echo.stop();
  await rm(root, { recursive: true, force: true });
});

function read(socket: Tls.TLSSocket, bytes: number): Promise<string> {
  return new Promise((resolve) => {
    let received = "";
    const onData = (data: Buffer) => {
      received += data.toString();
      if (received.length >= bytes) {
        socket.off("data", onData);
        resolve(received);
      }
    };
    socket.on("data", onData);
  });
}

function collect(events: AsyncIterable<ClientEvent>): ClientEvent[] {
  const seen: ClientEvent[] = [];
  void (async () => {
    for await (const event of events) seen.push(event);
  })();
  return seen;
}

async function waitFor(condition: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe("tunnel", () => {
  test("forwards TLS to the route target", async () => {
    const connection = await client.connect("default", { api: echo.target });
    const session = await relay.next();
    expect(session.routes).toEqual(["api"]);

    const socket = await session.connectTls(7, `api.${HOSTNAME}`, identity.certificate);
    socket.write("hello");
    expect(await read(socket, 10)).toBe("echo:hello");

    const large = "x".repeat(200_000);
    const reply = read(socket, large.length);
    socket.write(large);
    const received = await reply;
    expect(received.replaceAll("echo:", "").length).toBe(large.length);

    expect(connection.status()).toMatchObject({ state: "connected", connections: 1 });
    socket.end();
    const closing = await Promise.race([session.next("end"), session.next("reset")]);
    expect(closing.conn).toBe(7);
    await connection.close();
  });

  test("serves the root route", async () => {
    const connection = await client.connect("default", { "@": echo.target });
    const session = await relay.next();
    const socket = await session.connectTls(1, HOSTNAME, identity.certificate);
    socket.write("root");
    expect(await read(socket, 9)).toBe("echo:root");
    await connection.close();
  });

  test("resets unknown routes", async () => {
    const connection = await client.connect("default", { api: echo.target });
    const session = await relay.next();
    session.open(3, `admin.${HOSTNAME}`);
    expect(await session.next("reset")).toEqual({ type: "reset", conn: 3, code: "unknown_route" });
    await connection.close();
  });

  test("resets connections beyond the advertised max_conns", async () => {
    const connection = await client.connect("default", { api: echo.target });
    const session = await relay.next();
    for (let conn = 1; conn <= 256; conn++) session.open(conn, `api.${HOSTNAME}`);
    session.open(257, `api.${HOSTNAME}`);
    expect(await session.next("reset")).toEqual({ type: "reset", conn: 257, code: "too_many_connections" });
    expect(connection.status().connections).toBe(256);
    await connection.close();
  });

  test("reconnects after the bridge closes", async () => {
    const connection = await client.connect("default", { api: echo.target });
    const events = collect(connection.events);
    (await relay.next()).close();
    await relay.next();
    await waitFor(() => events.some((event) => event.type === "reconnecting"));
    await connection.close();
  });

  test("re-attaches only when route names change", async () => {
    const connection = await client.connect("default", { api: echo.target });
    await relay.next();

    connection.setRoutes({ api: "127.0.0.1:9" });
    const reattached = relay.next();
    const early = await Promise.race([
      reattached.then(() => "attached"),
      new Promise((resolve) => setTimeout(() => resolve("none"), 300)),
    ]);
    expect(early).toBe("none");
    expect(connection.status().routes).toEqual({ api: "127.0.0.1:9" });

    connection.setRoutes({ api: echo.target, "@": echo.target });
    const session = await reattached;
    expect([...session.routes].sort()).toEqual(["@", "api"]);
    await connection.close();
  });

  test("rejects invalid routes before connecting", async () => {
    await expect(client.connect("default", { api: "http://x" })).rejects.toThrow("Invalid target");
    await expect(
      client.connect("default", { api: { target: echo.target, proxyProtocol: "v3" as "v2" } }),
    ).rejects.toThrow("Invalid proxyProtocol");
  });

  test("writes route options before the payload", async () => {
    const recorder = await recordingServer();
    try {
      const connection = await client.connect("default", {
        api: { target: recorder.target, proxyProtocol: "v1" },
      });
      const session = await relay.next();
      const socket = await session.connectTls(5, `api.${HOSTNAME}`, identity.certificate, "203.0.113.9:51234");
      socket.write("hello");
      const received = await recorder.received(47);
      expect(received.toString("latin1")).toBe("PROXY TCP4 203.0.113.9 0.0.0.0 51234 443\r\nhello");
      await connection.close();
    } finally {
      recorder.stop();
    }
  });

  test("writes a PROXY v2 header before the payload", async () => {
    const recorder = await recordingServer();
    try {
      const connection = await client.connect("default", {
        api: { target: recorder.target, proxyProtocol: "v2" },
      });
      const session = await relay.next();
      const peer = "[2001:db8::1]:443";
      const socket = await session.connectTls(5, `api.${HOSTNAME}`, identity.certificate, peer);
      socket.write("hello");
      const header = proxyHeader("v2", peer, `api.${HOSTNAME}`);
      const received = await recorder.received(header.length + 5);
      expect(received.subarray(0, header.length)).toEqual(Buffer.from(header));
      expect(received.subarray(header.length).toString("latin1")).toBe("hello");
      await connection.close();
    } finally {
      recorder.stop();
    }
  });

  test("fails on fatal attach errors", async () => {
    relay.attachError = "bad_token";
    await expect(client.connect("default", { api: echo.target })).rejects.toMatchObject({ code: "bad_token" });
  });

  test("picks up a certificate the server renewed while offline", async () => {
    const renewed = await renewedCertificate(identity.privateKey);
    relay.served = { certificate: renewed, chain: "" };
    const connection = await client.connect("default", { api: echo.target });
    expect(connection.identity.certificate).toBe(renewed);
    const saved = await store.load("default");
    expect(saved?.certificate).toBe(renewed);
    expect(saved?.privateKey).toBe(identity.privateKey);

    const session = await relay.next();
    const socket = await session.connectTls(5, `api.${HOSTNAME}`, renewed);
    const presented = new X509Certificate(socket.getPeerCertificate().raw);
    expect(presented.fingerprint256).toBe(new X509Certificate(renewed).fingerprint256);
    await connection.close();
  });
});

describe("route conflicts", () => {
  test("retry by default and report each conflict", async () => {
    relay.attachError = "route_conflict";
    const events: ClientEvent[] = [];
    const connecting = client.connect(
      "default",
      { web: echo.target, api: echo.target },
      { onEvent: (event) => events.push(event) },
    );
    await waitFor(() => events.filter((event) => event.type === "route-conflict").length >= 2);
    expect(events.find((event) => event.type === "route-conflict")).toEqual({
      type: "route-conflict",
      routes: ["api", "web"],
    });
    relay.attachError = undefined;
    const connection = await connecting;
    expect(connection.status().state).toBe("connected");
    await connection.close();
  });

  test("fail connect with code route_conflict when asked to", async () => {
    relay.attachError = "route_conflict";
    const events: ClientEvent[] = [];
    const error = await client.connect(
      "default",
      { api: echo.target },
      { onRouteConflict: "fail", onEvent: (event) => events.push(event) },
    ).catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(SelvageTunnelClientError);
    expect(error).toMatchObject({ code: "route_conflict" });
    expect((error as Error).message).toContain("route_conflict");
    expect(relay.sockets.opened).toBe(1);
    expect(events.map((event) => event.type)).toEqual(["connecting", "route-conflict", "stopped"]);
  });
});

describe("urls", () => {
  test("map each route to its public URL and follow setRoutes", async () => {
    const connection = await client.connect("default", { api: echo.target, "@": echo.target });
    expect(connection.urls).toEqual({ api: `https://api.${HOSTNAME}`, "@": `https://${HOSTNAME}` });
    connection.setRoutes({ web: echo.target });
    expect(connection.urls).toEqual({ web: `https://web.${HOSTNAME}` });
    await connection.close();
  });

  test("publicUrl builds the same URLs", () => {
    expect(publicUrl("api", HOSTNAME)).toBe(`https://api.${HOSTNAME}`);
    expect(publicUrl("@", HOSTNAME)).toBe(`https://${HOSTNAME}`);
  });
});

describe("ensure progress", () => {
  test("reports checking then ready for a tunnel with a current certificate", async () => {
    const stages: string[] = [];
    await client.ensure("default", { onProgress: (stage) => stages.push(stage) });
    expect(stages).toEqual(["checking-certificate", "ready"]);
  });

  test("reports saving a certificate the server renewed", async () => {
    relay.served = { certificate: await renewedCertificate(identity.privateKey), chain: "" };
    const stages: string[] = [];
    await client.ensure("default", { onProgress: (stage) => stages.push(stage) });
    expect(stages).toEqual(["checking-certificate", "saving-identity", "ready"]);
  });

  test("reports issuing a new certificate after a failed one", async () => {
    relay.states.push({ type: "failed", reason: "test" });
    const stages: string[] = [];
    const ensured = await client.ensure("default", { onProgress: (stage) => stages.push(stage) });
    expect(stages).toEqual([
      "checking-certificate",
      "generating-key",
      "generating-csr",
      "requesting-certificate",
      "waiting-certificate",
      "saving-identity",
      "ready",
    ]);
    expect(relay.certificateRequests).toEqual(["GET", "POST", "GET"]);
    expect(ensured.privateKey).not.toBe(identity.privateKey);
  });
});

describe("connect signal", () => {
  test("an aborted signal rejects before connecting", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      client.connect("default", { api: echo.target }, { signal: controller.signal }),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(relay.sockets.opened).toBe(0);
    expect(relay.certificateRequests).toEqual([]);
  });

  test("aborts an attach the server never answers", async () => {
    relay.silent = true;
    const controller = new AbortController();
    const events: ClientEvent[] = [];
    const connecting = client.connect(
      "default",
      { api: echo.target },
      { signal: controller.signal, onEvent: (event) => events.push(event) },
    );
    await waitFor(() => relay.sockets.opened === 1);
    const reason = new Error("gave up");
    controller.abort(reason);
    await expect(connecting).rejects.toBe(reason);
    await waitFor(() => relay.sockets.closed === 1);
    expect(events.at(-1)).toEqual({ type: "stopped" });
  });
});
