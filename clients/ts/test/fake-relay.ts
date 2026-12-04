import "reflect-metadata";
import * as Net from "node:net";
import { createServer } from "node:http";
import { Duplex } from "node:stream";
import * as Tls from "node:tls";
import { WebSocketServer, type WebSocket } from "ws";
import { SubjectAlternativeNameExtension, X509CertificateGenerator } from "@peculiar/x509";
import { WEBSOCKET_SUBPROTOCOL, buildDataFrame, parseDataFrame } from "../src/protocol/bridge.js";
import type { Identity } from "../src/index.js";

export const HOSTNAME = "demo.test";
export const TOKEN = "secret-token";

function pem(label: string, der: ArrayBuffer): string {
  const lines = Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

async function selfSigned(hostname: string, keys: CryptoKeyPair): Promise<string> {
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
  return certificate.toString("pem");
}

/** A self-signed identity for `demo.test` and `*.demo.test`. */
export async function testIdentity(): Promise<Identity> {
  const keys = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  return {
    id: "demo",
    hostname: HOSTNAME,
    token: TOKEN,
    privateKey: pem("PRIVATE KEY", await crypto.subtle.exportKey("pkcs8", keys.privateKey)),
    certificate: await selfSigned(HOSTNAME, keys),
    chain: "",
    certificateExpiry: new Date(Date.now() + 86_400_000).toISOString(),
  };
}

/** A new certificate for the same key, as a server renewal produces. */
export async function renewedCertificate(privateKeyPem: string): Promise<string> {
  const der = Buffer.from(privateKeyPem.replace(/-----[^-]+-----|\s/g, ""), "base64");
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const privateKey = await crypto.subtle.importKey("pkcs8", der, algorithm, true, ["sign"]);
  const { d: _d, key_ops: _ops, ...jwk } = await crypto.subtle.exportKey("jwk", privateKey);
  const publicKey = await crypto.subtle.importKey("jwk", jwk, algorithm, true, ["verify"]);
  return selfSigned(HOSTNAME, { privateKey, publicKey });
}

type Control = Record<string, unknown> & { type: string };

export class RelaySession {
  readonly controls: Control[] = [];
  private readonly pipes = new Map<number, Duplex>();
  private readonly waiters: Array<(message: Control) => void> = [];

  constructor(
    readonly socket: WebSocket,
    readonly routes: ReadonlyArray<string>,
  ) {}

  /** Opens a public connection and returns its plaintext side for a TLS client. */
  open(conn: number, sni: string, peer = "203.0.113.9"): Duplex {
    const socket = this.socket;
    const publicSide = new Duplex({
      read() {},
      write(chunk: Uint8Array, _encoding, callback) {
        for (let offset = 0; offset < chunk.length; offset += 32 * 1024) {
          socket.send(buildDataFrame(conn, chunk.subarray(offset, offset + 32 * 1024)));
        }
        callback();
      },
      final(callback) {
        socket.send(JSON.stringify({ type: "end", conn }));
        callback();
      },
    });
    this.pipes.set(conn, publicSide);
    socket.send(JSON.stringify({ type: "open", conn, peer, sni, alpn: "" }));
    return publicSide;
  }

  /** Opens a public TLS connection to a route. */
  connectTls(conn: number, sni: string, ca: string, peer?: string): Promise<Tls.TLSSocket> {
    const socket = Tls.connect({ socket: this.open(conn, sni, peer), servername: sni, ca });
    return new Promise((resolve, reject) => {
      socket.once("secureConnect", () => resolve(socket));
      socket.once("error", reject);
    });
  }

  /** Resolves with the next control message from the client matching `type`. */
  next(type: string): Promise<Control> {
    const existing = this.controls.findIndex((message) => message.type === type);
    if (existing !== -1) return Promise.resolve(this.controls.splice(existing, 1)[0]!);
    return new Promise((resolve) => {
      const waiter = (message: Control) => {
        if (message.type !== type) return;
        this.waiters.splice(this.waiters.indexOf(waiter), 1);
        this.controls.splice(this.controls.indexOf(message), 1);
        resolve(message);
      };
      this.waiters.push(waiter);
    });
  }

  onMessage(data: Buffer, isBinary: boolean): void {
    if (!isBinary) {
      const control = JSON.parse(data.toString("utf8")) as Control;
      this.controls.push(control);
      if (control.type === "end") this.pipes.get(control.conn as number)?.push(null);
      if (control.type === "reset") this.pipes.get(control.conn as number)?.destroy();
      for (const waiter of [...this.waiters]) waiter(control);
      return;
    }
    const frame = parseDataFrame(new Uint8Array(data));
    if (frame !== null) this.pipes.get(frame.conn)?.push(Buffer.from(frame.payload));
  }

  close(): void {
    this.socket.close(1001, "test");
  }
}

export interface FakeRelay {
  readonly url: URL;
  readonly next: () => Promise<RelaySession>;
  attachError: string | undefined;
  /** Accept the WebSocket but never answer `attach`. */
  silent: boolean;
  /** Never answer certificate requests. */
  hangCertificate: boolean;
  /** Certificate states the API reports first, one per GET, before the ready certificate. */
  readonly states: Array<Record<string, unknown>>;
  /** The certificate the API reports; defaults to the identity's. */
  served: { certificate: string; chain: string } | undefined;
  /** Bridge WebSockets opened and closed so far. */
  readonly sockets: { opened: number; closed: number };
  /** Requests to the certificate endpoint, as `METHOD`. */
  readonly certificateRequests: string[];
  readonly stop: () => Promise<void>;
}

/** Serves the bridge and the certificate endpoint used by `ensure()`. */
export async function fakeRelay(identity: Pick<Identity, "certificate" | "chain">): Promise<FakeRelay> {
  const sessions: RelaySession[] = [];
  const waiters: Array<(session: RelaySession) => void> = [];
  const relay: FakeRelay = {
    url: new URL("http://127.0.0.1"),
    attachError: undefined,
    silent: false,
    hangCertificate: false,
    states: [],
    served: undefined,
    sockets: { opened: 0, closed: 0 },
    certificateRequests: [],
    next: () => {
      const session = sessions.shift();
      if (session !== undefined) return Promise.resolve(session);
      return new Promise((resolve) => waiters.push(resolve));
    },
    stop: async () => {
      for (const client of wss.clients) client.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };

  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    if (url.pathname === "/api/tunnel/demo/certificate") {
      relay.certificateRequests.push(request.method ?? "GET");
      if (relay.hangCertificate) return;
      if (request.method === "POST") {
        response.writeHead(202, { "content-type": "application/json" });
        response.end(JSON.stringify({ id: "cert", state: { type: "issuing" } }));
        return;
      }
      const next = relay.states.shift();
      const served = relay.served ?? identity;
      const state = next ?? {
        type: "ready",
        certificate: served.certificate,
        chain: served.chain,
        expiry: new Date(Date.now() + 86_400_000).toISOString(),
      };
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ id: "cert", state }));
      return;
    }
    response.writeHead(404);
    response.end("not found");
  });

  const wss = new WebSocketServer({ noServer: true });
  server.on("upgrade", (request, socket, head) => {
    if (new URL(request.url ?? "/", "http://127.0.0.1").pathname !== "/api/tunnel/demo/connect") {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(request, socket, head, (ws) => wss.emit("connection", ws, request));
  });

  wss.on("connection", (ws) => {
    let session: RelaySession | undefined;
    relay.sockets.opened++;
    ws.on("close", () => { relay.sockets.closed++; });
    ws.on("message", (data, isBinary) => {
      if (session !== undefined) {
        session.onMessage(data as Buffer, isBinary);
        return;
      }
      if (relay.silent) return;
      const attach = JSON.parse(data.toString("utf8")) as { token: string; routes: string[] };
      if (attach.token !== TOKEN || relay.attachError !== undefined) {
        ws.send(JSON.stringify({ type: "attach_error", code: relay.attachError ?? "bad_token" }));
        ws.close(1008, "attach failed");
        return;
      }
      session = new RelaySession(ws, attach.routes);
      ws.send(JSON.stringify({
        type: "attached",
        session: `sess_${sessions.length}`,
        routes: attach.routes,
        heartbeat_ms: 15_000,
        idle_timeout_ms: 45_000,
      }));
      const waiter = waiters.shift();
      if (waiter !== undefined) waiter(session);
      else sessions.push(session);
    });
  });

  return new Promise<FakeRelay>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") throw new Error("no relay port");
      (relay as { url: URL }).url = new URL(`http://127.0.0.1:${address.port}`);
      resolve(relay);
    });
  });
}

export async function echoServer(): Promise<{ readonly target: string; readonly stop: () => void }> {
  const server = Net.createServer((socket) => {
    socket.on("data", (data) => socket.write(Buffer.concat([Buffer.from("echo:"), data])));
    socket.on("error", () => undefined);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as Net.AddressInfo;
  return {
    target: `127.0.0.1:${address.port}`,
    stop: () => server.close(),
  };
}

/** A target that records what its first connection sends. */
export async function recordingServer(): Promise<{
  readonly target: string;
  readonly received: (bytes: number) => Promise<Buffer>;
  readonly data: () => Buffer;
  readonly stop: () => void;
}> {
  const chunks: Buffer[] = [];
  let wanted: { bytes: number; resolve: (data: Buffer) => void } | undefined;
  const check = () => {
    const data = Buffer.concat(chunks);
    if (wanted !== undefined && data.length >= wanted.bytes) wanted.resolve(data);
  };
  const server = Net.createServer((socket) => {
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      check();
    });
    socket.on("error", () => undefined);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as Net.AddressInfo;
  return {
    target: `127.0.0.1:${address.port}`,
    received: (bytes) =>
      new Promise((resolve) => {
        wanted = { bytes, resolve };
        check();
      }),
    data: () => Buffer.concat(chunks),
    stop: () => server.close(),
  };
}
