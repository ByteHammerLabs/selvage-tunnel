/**
 * OpenCode `pair --remote`-style two-client chat example.
 *
 * One local service is the shared backend:
 *
 *   local host page ─┐
 *                    ├─ SSE /api/events + POST /api/message
 *   remote paired ───┘
 *
 * The host opens a local-only link; the remote client opens the one-time
 * pairing link. Both clients receive the same broadcast messages, which is the
 * part an echo-only demo does not show.
 *
 * This is relay mode, not the P2P host/join mode in pkg/client/peer.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { parseArgs } from "node:util";
import { Client, Storage, type ClientEvent } from "../src/index.js";

const PAIR_TTL_MS = 5 * 60_000;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_FILE_BYTES = 256 * 1024 * 1024;
const MAX_HISTORY = 100;
const HEARTBEAT_MS = 10_000;

type Role = "host" | "remote";

interface ChatMessage {
  id: string;
  sender: Role;
  text: string;
  at: string;
}

interface StoredFile {
  id: string;
  name: string;
  size: number;
  sha256: string;
  mime: string;
  sender: Role;
  at: string;
  path: string;
}

type PublicFile = Omit<StoredFile, "path">;

class BodyTooLarge extends Error {}

class DemoSession {
  readonly hostToken = randomBytes(32).toString("base64url");

  private pairCode = "";
  private pairSession = "";
  private pairExpires = 0;
  private pairUsed = false;

  private readonly history: ChatMessage[] = [];
  private readonly files = new Map<string, StoredFile>();
  private readonly streams = new Set<ServerResponse>();
  private readonly heartbeats = new Map<ServerResponse, NodeJS.Timeout>();

  constructor(private readonly fileRoot: string) {}

  issuePairing(ttl: number): void {
    this.pairCode = randomBytes(16).toString("hex");
    this.pairSession = randomBytes(32).toString("base64url");
    this.pairExpires = Date.now() + ttl;
    this.pairUsed = false;
  }

  hostLink(localBase: string): string {
    return `${localBase}/?host=${encodeURIComponent(this.hostToken)}`;
  }

  pairingLink(publicBase: string): string {
    return `${publicBase}/auth/connect/${this.pairCode}`;
  }

  handle(request: IncomingMessage, response: ServerResponse): void {
    const url = new URL(request.url ?? "/", "http://localhost");
    const path = url.pathname;

    if (path === "/health") {
      response.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      response.end("ok\n");
      return;
    }

    if (path === "/" && url.searchParams.has("host")) {
      if (!safeEqual(url.searchParams.get("host") ?? "", this.hostToken)) {
        response.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("invalid host link\n");
        return;
      }
      setCookie(response, "host_session", this.hostToken, false);
      redirect(response, "/");
      return;
    }

    if (path.startsWith("/auth/connect/")) {
      const code = decodeURIComponent(path.slice("/auth/connect/".length));
      if (code.includes("/") || !this.consumePairing(code)) {
        response.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("pairing link is invalid, expired, or already used\n");
        return;
      }
      setCookie(response, "pair_session", this.pairSession, true);
      redirect(response, "/");
      return;
    }

    const role = this.role(request);
    if (path === "/api/events") {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      this.openEvents(request, response, role);
      return;
    }

    if (path === "/api/message") {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      if (request.method !== "POST") {
        response.writeHead(405, { Allow: "POST" });
        response.end();
        return;
      }
      void this.acceptMessage(request, response, role);
      return;
    }

    if (path === "/api/files") {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      if (request.method === "GET") {
        json(response, 200, [...this.files.values()].map(publicFile).sort((a, b) => b.at.localeCompare(a.at)));
        return;
      }
      if (request.method === "POST") {
        void this.acceptFile(request, response, role, url.searchParams.get("name") ?? "file");
        return;
      }
      response.writeHead(405, { Allow: "GET, POST" });
      response.end();
      return;
    }

    if (path.startsWith("/api/files/")) {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      const id = decodeURIComponent(path.slice("/api/files/".length));
      if (id === "" || id.includes("/")) {
        response.writeHead(404);
        response.end();
        return;
      }
      const file = this.files.get(id);
      if (file === undefined) {
        json(response, 404, { error: "file not found" });
        return;
      }
      if (request.method === "GET") {
        void this.serveFile(request, response, file);
        return;
      }
      if (request.method === "DELETE") {
        void this.removeFile(response, file);
        return;
      }
      response.writeHead(405, { Allow: "GET, DELETE" });
      response.end();
      return;
    }

    if (path === "/api/session") {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      json(response, 200, {
        status: role === "host" ? "host" : "paired",
        service: "opencode-pair-like",
        role,
      });
      return;
    }

    if (path === "/api/echo") {
      if (role === null) {
        json(response, 401, { error: "pairing required" });
        return;
      }
      this.handleEcho(request, response);
      return;
    }

    if (path === "/") {
      if (role === null) {
        response.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("pairing required: open the host link or the one-time pairing link printed at startup\n");
        return;
      }
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      response.end(chatPage());
      return;
    }

    response.writeHead(404);
    response.end();
  }

  async close(): Promise<void> {
    for (const [response, timer] of this.heartbeats) {
      clearInterval(timer);
      if (!response.writableEnded) {
        try {
          response.end();
        } catch {
          // Connection already gone.
        }
      }
    }
    this.heartbeats.clear();
    this.streams.clear();
    await rm(this.fileRoot, { recursive: true, force: true }).catch(() => undefined);
  }

  private consumePairing(code: string): boolean {
    if (this.pairUsed || this.pairCode === "" || Date.now() > this.pairExpires) return false;
    if (!safeEqual(code, this.pairCode)) return false;
    this.pairUsed = true;
    return true;
  }

  private role(request: IncomingMessage): Role | null {
    if (safeEqual(cookie(request, "host_session") ?? "", this.hostToken)) return "host";
    if (
      this.pairSession !== "" &&
      safeEqual(cookie(request, "pair_session") ?? "", this.pairSession)
    ) {
      return "remote";
    }
    return null;
  }

  private openEvents(request: IncomingMessage, response: ServerResponse, role: Role): void {
    response.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    response.flushHeaders();
    this.writeEvent(response, "ready", { role });
    for (const message of this.history) this.writeEvent(response, "message", message);
    for (const file of this.files.values()) this.writeEvent(response, "file", publicFile(file));
    this.streams.add(response);

    const timer = setInterval(() => {
      if (!response.writableEnded) response.write(": keepalive\n\n");
    }, HEARTBEAT_MS);
    timer.unref();
    this.heartbeats.set(response, timer);

    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      clearInterval(timer);
      this.heartbeats.delete(response);
      this.streams.delete(response);
      if (!response.writableEnded) {
        try {
          response.end();
        } catch {
          // Connection already gone.
        }
      }
    };
    request.on("close", cleanup);
    response.on("close", cleanup);
  }

  private async acceptMessage(
    request: IncomingMessage,
    response: ServerResponse,
    sender: Role,
  ): Promise<void> {
    let text: string;
    try {
      const raw = await readBody(request, MAX_BODY_BYTES);
      const value = JSON.parse(raw.toString("utf8")) as { text?: unknown };
      if (typeof value.text !== "string" || value.text.trim() === "" || value.text.length > 16 * 1024) {
        throw new Error("message must be a non-empty string under 16 KiB");
      }
      text = value.text;
    } catch (error) {
      if (error instanceof BodyTooLarge) {
        json(response, 413, { error: "message body is limited to 64 KiB" });
        return;
      }
      json(response, 400, { error: error instanceof Error ? error.message : "invalid message" });
      return;
    }

    const message: ChatMessage = {
      id: randomBytes(8).toString("hex"),
      sender,
      text,
      at: new Date().toISOString(),
    };
    this.history.push(message);
    if (this.history.length > MAX_HISTORY) this.history.shift();
    this.broadcast("message", message);
    json(response, 200, message);
  }

  private handleEcho(request: IncomingMessage, response: ServerResponse): void {
    if (request.method === "POST") {
      void (async () => {
        try {
          const body = await readBody(request, 16 * 1024 * 1024);
          response.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "Content-Length": String(body.length),
            "X-Echo-Bytes": String(body.length),
          });
          response.end(body);
        } catch (error) {
          if (error instanceof BodyTooLarge) {
            json(response, 413, { error: "echo payload is limited to 16 MiB" });
            return;
          }
          json(response, 400, { error: error instanceof Error ? error.message : "echo failed" });
        }
      })();
      return;
    }
    if (request.method === "GET") {
      const text = new URL(request.url ?? "/", "http://localhost").searchParams.get("text") ?? "hello";
      response.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      response.end(`echo:${text}\n`);
      return;
    }
    response.writeHead(405, { Allow: "GET, POST" });
    response.end();
  }

  private async acceptFile(
    request: IncomingMessage,
    response: ServerResponse,
    sender: Role,
    requestedName: string,
  ): Promise<void> {
    const id = randomBytes(8).toString("hex");
    const name = safeFilename(requestedName);
    const path = join(this.fileRoot, id);
    const hash = createHash("sha256");
    let size = 0;
    const limiter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        size += chunk.length;
        if (size > MAX_FILE_BYTES) {
          callback(new BodyTooLarge());
          return;
        }
        hash.update(chunk);
        callback(null, chunk);
      },
    });

    try {
      await pipeline(request, limiter, createWriteStream(path, { mode: 0o600 }));
    } catch (error) {
      await rm(path, { force: true }).catch(() => undefined);
      if (error instanceof BodyTooLarge) {
        json(response, 413, { error: "file is limited to 256 MiB" });
        return;
      }
      json(response, 400, { error: error instanceof Error ? error.message : "upload failed" });
      return;
    }

    const file: StoredFile = {
      id,
      name,
      size,
      sha256: hash.digest("hex"),
      mime: typeof request.headers["content-type"] === "string"
        ? request.headers["content-type"]
        : "application/octet-stream",
      sender,
      at: new Date().toISOString(),
      path,
    };
    this.files.set(id, file);
    const publicValue = publicFile(file);
    this.broadcast("file", publicValue);
    json(response, 200, publicValue);
  }

  private async serveFile(request: IncomingMessage, response: ServerResponse, file: StoredFile): Promise<void> {
    const headers: Record<string, string> = {
      "Accept-Ranges": "bytes",
      "Content-Type": file.mime,
      "Content-Disposition": contentDisposition(file.name),
    };
    let start = 0;
    let end = file.size - 1;
    let status = 200;
    const range = request.headers.range;
    if (range !== undefined) {
      const parsed = parseRange(range, file.size);
      if (parsed === null) {
        response.writeHead(416, { "Content-Range": `bytes */${file.size}` });
        response.end();
        return;
      }
      start = parsed.start;
      end = parsed.end;
      status = 206;
      headers["Content-Range"] = `bytes ${start}-${end}/${file.size}`;
    }
    headers["Content-Length"] = String(file.size === 0 ? 0 : end - start + 1);
    response.writeHead(status, headers);
    if (file.size === 0) {
      response.end();
      return;
    }
    await pipeline(createReadStream(file.path, { start, end }), response).catch(() => undefined);
  }

  private async removeFile(response: ServerResponse, file: StoredFile): Promise<void> {
    this.files.delete(file.id);
    await rm(file.path, { force: true }).catch(() => undefined);
    this.broadcast("file-removed", { id: file.id });
    response.writeHead(204);
    response.end();
  }

  private broadcast(event: string, data: unknown): void {
    for (const response of this.streams) this.writeEvent(response, event, data);
  }

  private writeEvent(response: ServerResponse, event: string, data: unknown): void {
    if (response.writableEnded) return;
    try {
      response.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    } catch {
      response.destroy();
    }
  }
}

const parsed = parseArgs({
  options: {
    api: { type: "string" },
    profile: { type: "string" },
    route: { type: "string" },
    listen: { type: "string" },
    "ca-cert": { type: "string" },
    "public-port": { type: "string" },
    storage: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
  allowPositionals: false,
});

if (parsed.values.help === true) {
  console.log(`Usage: tsx examples/opencode-pair.ts [options]

  --api <url>           selvage-tunnel/OpenTunnel API base URL
  --profile <name>      local tunnel profile (default: opencode)
  --route <name>        public route: @, one DNS label, or random by default
  --listen <addr>       local HTTP listen address (default: 127.0.0.1:0)
  --ca-cert <path>      extra CA PEM for a local/test API
  --public-port <port>  append a port to the printed public/pairing URLs
  --storage <dir>       identity storage directory

Open the printed host page locally and the pairing link on another device.
Both pages use /api/events (SSE) and /api/message to share one chat session.
Files use POST/GET /api/files (upload/list) and /api/files/<id> (download/delete).
The local endpoints also include /health, /api/session and /api/echo.`);
  process.exit(0);
}

const profile = parsed.values.profile ?? "opencode";
const route = parsed.values.route ?? randomBytes(8).toString("hex");
const listen = parsed.values.listen ?? "127.0.0.1:0";
const demoRoot = await mkdtemp(join(tmpdir(), "opencode-pair-files-"));
const demo = new DemoSession(demoRoot);
const server = createServer((request, response) => demo.handle(request, response));
let tunnel: Awaited<ReturnType<Client["connect"]>> | undefined;
let client: Client | undefined;

try {
  await listenOn(server, listen);
  const target = localTarget(server);
  client = new Client({
    ...(parsed.values.api === undefined ? {} : { api: new URL(parsed.values.api) }),
    ...(parsed.values["ca-cert"] === undefined ? {} : { caCert: parsed.values["ca-cert"] }),
    ...(parsed.values.storage === undefined ? {} : { storage: Storage.at(parsed.values.storage) }),
  });

  tunnel = await client.connect(
    profile,
    { [route]: target },
    {
      onProgress: (stage) => console.error(`provisioning: ${stage}`),
      onEvent: logEvent,
    },
  );
  demo.issuePairing(PAIR_TTL_MS);

  const baseUrl = tunnel.urls[route] ?? `https://${route}.${tunnel.identity.hostname}`;
  const publicPort = parsed.values["public-port"];
  if (publicPort !== undefined && !validPort(publicPort)) {
    throw new Error(`invalid --public-port ${publicPort}`);
  }
  const publicUrl = publicPort === undefined ? baseUrl : withPort(baseUrl, publicPort);
  const localBase = `http://${target}`;
  console.log(`local service: http://${target}`);
  console.log(`host page:     ${demo.hostLink(localBase)}`);
  console.log(`public URL:    ${publicUrl}`);
  console.log(`pairing link:  ${demo.pairingLink(publicUrl)}`);
  console.log("Links work once and expire in 5 minutes.");
  console.log("Open the host page locally and the pairing link on another device.");
  console.log("Press Ctrl-C to stop.");

  await waitForSignal();
} finally {
  await demo.close();
  await tunnel?.close();
  await client?.dispose();
  await closeServer(server);
}

function chatPage(): string {
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>OpenCode pair-like chat</title>
<style>
  body { font-family: ui-sans-serif, system-ui, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; }
  #messages, #files { list-style: none; padding: 0; min-height: 2rem; }
  #messages li, #files li { padding: .35rem .5rem; border-bottom: 1px solid #ddd; white-space: pre-wrap; }
  #send, #upload { display: flex; gap: .5rem; }
  #text { flex: 1; padding: .5rem; }
  #status, #upload-status { color: #555; }
</style>
<body>
<h1>OpenCode pair-like chat</h1>
<p id="status">connecting…</p>
<h2>Messages</h2>
<ul id="messages"></ul>
<form id="send">
  <input id="text" autocomplete="off" placeholder="Message through the relay..." autofocus>
  <button>Send</button>
</form>
<h2>Files</h2>
<ul id="files"></ul>
<form id="upload">
  <input id="file" type="file">
  <button>Upload</button>
</form>
<p id="upload-status"></p>
<script>
const list = document.getElementById("messages");
const files = document.getElementById("files");
const status = document.getElementById("status");
const uploadStatus = document.getElementById("upload-status");
const input = document.getElementById("text");
const fileInput = document.getElementById("file");
const knownFiles = new Set();
const source = new EventSource("/api/events");
function addFile(file) {
  if (knownFiles.has(file.id)) return;
  knownFiles.add(file.id);
  const item = document.createElement("li");
  const link = document.createElement("a");
  link.href = "/api/files/" + encodeURIComponent(file.id);
  link.download = file.name;
  link.textContent = file.name;
  item.append(link, " (" + file.size + " bytes, sha256 " + file.sha256.slice(0, 12) + "…)");
  files.appendChild(item);
}
function removeFile(id) {
  knownFiles.delete(id);
  for (const item of [...files.children]) {
    const link = item.querySelector("a");
    if (link && link.href.endsWith("/" + encodeURIComponent(id))) item.remove();
  }
}
async function loadFiles() {
  const response = await fetch("/api/files");
  if (!response.ok) return;
  for (const file of await response.json()) addFile(file);
}
source.addEventListener("file", (event) => addFile(JSON.parse(event.data)));
source.addEventListener("file-removed", (event) => removeFile(JSON.parse(event.data).id));
loadFiles();
source.addEventListener("ready", (event) => {
  const data = JSON.parse(event.data);
  status.textContent = "connected as " + data.role;
});
source.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  const item = document.createElement("li");
  item.textContent = "[" + message.sender + "] " + message.text;
  list.appendChild(item);
});
source.onerror = () => { status.textContent = "event stream disconnected; retrying…"; };
document.getElementById("send").addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = input.value;
  if (!text) return;
  input.value = "";
  const response = await fetch("/api/message", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
  if (!response.ok) status.textContent = "send failed: " + (await response.text());
});
document.getElementById("upload").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = fileInput.files && fileInput.files[0];
  if (!file) return;
  uploadStatus.textContent = "uploading " + file.name + "…";
  const response = await fetch("/api/files?name=" + encodeURIComponent(file.name), {
    method: "POST",
    headers: { "Content-Type": file.type || "application/octet-stream" },
    body: file,
  });
  if (!response.ok) {
    uploadStatus.textContent = "upload failed: " + (await response.text());
    return;
  }
  const uploaded = await response.json();
  uploadStatus.textContent = "uploaded " + uploaded.name + " (" + uploaded.size + " bytes)";
  fileInput.value = "";
});
</script>
</body>
</html>`;
}

function publicFile(file: StoredFile): PublicFile {
  const { path: _path, ...rest } = file;
  return rest;
}

function safeFilename(value: string): string {
  const name = basename(value).replace(/[^A-Za-z0-9._() -]/g, "_").trim();
  return name === "" ? "file" : name.slice(0, 200);
}

function contentDisposition(name: string): string {
  const fallback = name.replace(/[^A-Za-z0-9._-]/g, "_");
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

function parseRange(value: string, size: number): { start: number; end: number } | null {
  const match = /^bytes=(\d*)-(\d*)$/.exec(value.trim());
  if (match === null) return null;
  const left = match[1] ?? "";
  const right = match[2] ?? "";
  if (left === "" && right === "") return null;
  let start: number;
  let end: number;
  if (left === "") {
    const suffix = Number(right);
    if (!Number.isInteger(suffix) || suffix <= 0) return null;
    start = Math.max(size - suffix, 0);
    end = size - 1;
  } else {
    start = Number(left);
    end = right === "" ? size - 1 : Number(right);
  }
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start > end || start >= size) {
    return null;
  }
  return { start, end: Math.min(end, size - 1) };
}

function json(response: ServerResponse, status: number, value: unknown): void {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(value));
}

function redirect(response: ServerResponse, location: string): void {
  response.writeHead(303, { Location: location });
  response.end();
}

function setCookie(response: ServerResponse, name: string, value: string, secure: boolean): void {
  const attributes = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax"];
  if (secure) attributes.push("Secure");
  response.setHeader("Set-Cookie", attributes.join("; "));
}

function cookie(request: IncomingMessage, name: string): string | null {
  const header = request.headers.cookie;
  if (header === undefined) return null;
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readBody(request: IncomingMessage, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > limit) throw new BodyTooLarge();
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}

function localTarget(server: Server): string {
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("local server has no TCP address");
  const host = address.address.includes(":") ? `[${address.address}]` : address.address;
  return `${host}:${address.port}`;
}

async function listenOn(server: Server, address: string): Promise<void> {
  const separator = address.lastIndexOf(":");
  if (separator < 0) throw new Error(`invalid --listen ${address}: use host:port`);
  const host = address.slice(0, separator);
  const port = Number(address.slice(separator + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`invalid --listen ${address}: invalid port`);
  }
  await new Promise<void>((resolve, reject) => {
    const failed = (error: Error) => reject(error);
    server.once("error", failed);
    server.listen(port, host, () => {
      server.off("error", failed);
      resolve();
    });
  });
}

async function closeServer(server: Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

function waitForSignal(): Promise<void> {
  return new Promise<void>((resolve) => {
    process.once("SIGINT", () => resolve());
    process.once("SIGTERM", () => resolve());
  });
}

function validPort(value: string): boolean {
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function withPort(raw: string, port: string): string {
  const parsed = new URL(raw);
  parsed.port = port;
  return parsed.origin;
}

function logEvent(event: ClientEvent): void {
  switch (event.type) {
    case "connecting":
      console.error(`bridge connecting (attempt ${event.attempt})`);
      break;
    case "connected":
      console.error(`bridge connected (session ${event.session})`);
      break;
    case "disconnected":
      console.error(`bridge disconnected: ${event.reason}`);
      break;
    case "reconnecting":
      console.error(`bridge reconnecting in ${event.delayMs}ms (attempt ${event.attempt})`);
      break;
    case "route-conflict":
      console.error(`route conflict: ${event.routes.join(", ")}`);
      break;
    case "connection-opened":
      console.error(`visitor conn=${event.conn} route=${event.route} peer=${event.peer}`);
      break;
    case "connection-closed":
      console.error(
        event.error === undefined
          ? `visitor conn=${event.conn} closed`
          : `visitor conn=${event.conn} closed: ${event.error}`,
      );
      break;
    case "certificate-renewed":
      console.error(`certificate renewed (expires ${event.expiry})`);
      break;
    case "stopped":
      console.error(event.error === undefined ? "tunnel stopped" : `tunnel stopped: ${event.error}`);
      break;
  }
}
