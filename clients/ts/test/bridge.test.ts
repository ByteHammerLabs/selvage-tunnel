import "reflect-metadata";
import { strict as assert } from "node:assert";
import { Buffer } from "node:buffer";
import { createServer } from "node:http";
import { SubjectAlternativeNameExtension, X509CertificateGenerator } from "@peculiar/x509";
import { WebSocketServer } from "ws";
import { describe, expect, it } from "vitest";
import { API, Tunnel } from "../src/index.js";
import type { Identity } from "../src/index.js";

async function testIdentity(hostname: string): Promise<Identity> {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const certificate = await X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: `CN=${hostname}`,
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 86_400_000),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
    keys,
    extensions: [new SubjectAlternativeNameExtension([
      { type: "dns", value: hostname },
      { type: "dns", value: `*.${hostname}` },
    ])],
  }, crypto);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
  const base64 = Buffer.from(pkcs8).toString("base64").match(/.{1,64}/g) ?? [];
  return {
    id: "abc",
    hostname,
    token: "token",
    privateKey: `-----BEGIN PRIVATE KEY-----\n${base64.join("\n")}\n-----END PRIVATE KEY-----\n`,
    certificate: certificate.toString("pem"),
    chain: certificate.toString("pem"),
    certificateExpiry: "2099-01-01T00:00:00.000Z",
  };
}

describe("bridge", () => {
  it("attaches, answers ping and resets an unknown route", async () => {
    const hostname = "abc.selvage-tunnel.test";
    const identity = await testIdentity(hostname);
    const server = createServer((_request, response) => {
      response.writeHead(404);
      response.end();
    });
    const wss = new WebSocketServer({ server });
    let pong = 0;
    let reset: { conn: number; code: string } | undefined;
    const seen = new Promise<void>((resolve) => {
      wss.on("connection", (socket) => {
        socket.on("message", (data, isBinary) => {
          if (isBinary) return;
          const message = JSON.parse(data.toString("utf8")) as { type: string; time_sent?: number; conn?: number; code?: string };
          if (message.type === "attach") {
            socket.send(JSON.stringify({
              type: "attached", session: "sess_1", routes: ["api"], heartbeat_ms: 15_000, idle_timeout_ms: 45_000,
            }));
            socket.send(JSON.stringify({ type: "ping", time_sent: 123 }));
            socket.send(JSON.stringify({ type: "open", conn: 7, peer: "203.0.113.9:1", sni: `nope.${hostname}`, alpn: "h2" }));
          }
          if (message.type === "pong") pong = message.time_sent ?? 0;
          if (message.type === "reset") {
            reset = { conn: message.conn ?? 0, code: message.code ?? "" };
            resolve();
          }
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    assert(address !== null && typeof address === "object");
    const api = new API(new URL(`http://127.0.0.1:${address.port}`));
    const tunnel = new Tunnel(api, identity, { api: { target: "127.0.0.1:9" } });
    await tunnel.start();
    await tunnel.waitForState("connected");
    await Promise.race([
      seen,
      new Promise((_, reject) => setTimeout(() => reject(new Error("no reset")), 2_000)),
    ]);
    expect(pong).toBe(123);
    expect(reset).toEqual({ conn: 7, code: "unknown_route" });
    tunnel.close();
    await new Promise<void>((resolve) => wss.close(() => server.close(() => resolve())));
  });
});
