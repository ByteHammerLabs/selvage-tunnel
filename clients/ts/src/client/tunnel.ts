import { EventEmitter } from "node:events";
import { connect as netConnect, type Socket } from "node:net";
import { Duplex } from "node:stream";
import { TLSSocket, createSecureContext, type SecureContext } from "node:tls";
import { WebSocket } from "ws";
import type { API } from "./api.js";
import type {
  ClientEvent,
  Identity,
  Routes,
  RuntimeState,
  TunnelStatus,
} from "./types.js";
import { decodeServerMessage } from "../protocol/control.js";
import {
  BridgeErrorCode,
  BridgeTiming,
  buildDataFrame,
  parseDataFrame,
} from "../protocol/bridge.js";
import { parseTarget, routeForSni } from "../protocol/names.js";
import { proxyHeader } from "../protocol/proxy.js";
import { publicUrls } from "./routes.js";
import { SelvageTunnelAttachError } from "./errors.js";
import type { Transport } from "./proxy.js";

const VERSION = "0.1.0";
const MAX_CONNS = 256;
/** Bytes queued on the WebSocket before local sockets stop being read. */
const HIGH_WATER_MARK = 1024 * 1024;
const LOW_WATER_MARK = 256 * 1024;
/** Bytes buffered for one public connection before it is treated as stalled. */
const STALLED_CHANNEL_BYTES = 8 * 1024 * 1024;
const DAY_MS = 24 * 60 * 60 * 1000;
const CERTIFICATE_CHECK_FRESH_MS = 12 * 60 * 60 * 1000;
const CERTIFICATE_CHECK_DUE_MS = 60 * 1000;
const RENEWAL_WINDOW_MS = 30 * DAY_MS;

type SessionEnd =
  | { type: "shutdown" }
  | { type: "routes-changed" }
  | { type: "fatal"; error: Error }
  | { type: "retry"; error: string; attached: boolean };

/** A validated route: its parsed target and options. */
export interface ResolvedRoute {
  target: { host: string; port: number };
  proxyProtocol?: "v1" | "v2" | undefined;
}

const ROUTE_KEYS = new Set(["target", "proxyProtocol"]);

/** Validates one route value, a `host:port` string or `{ target, proxyProtocol? }`. */
export function resolveRoute(name: string, value: unknown): ResolvedRoute {
  if (!/^@$|^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) {
    throw new Error(`Invalid route name '${name}'`);
  }
  let target: unknown = value;
  let proxyProtocol: "v1" | "v2" | undefined;
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    for (const key of Object.keys(value)) {
      if (!ROUTE_KEYS.has(key)) {
        throw new Error(`Unknown option '${key}' for route '${name}': expected target or proxyProtocol`);
      }
    }
    const options = value as { target?: unknown; proxyProtocol?: unknown };
    if (options.target === undefined) throw new Error(`Route '${name}' has no target`);
    target = options.target;
    if (options.proxyProtocol !== undefined) {
      if (options.proxyProtocol !== "v1" && options.proxyProtocol !== "v2") {
        throw new Error(
          `Invalid proxyProtocol '${String(options.proxyProtocol)}' for route '${name}': use "v1" or "v2"`,
        );
      }
      proxyProtocol = options.proxyProtocol;
    }
  }
  const parsed = typeof target === "string" ? parseTarget(target) : null;
  if (parsed === null) throw new Error(`Invalid target '${String(target)}' for route '${name}': use host:port`);
  return proxyProtocol === undefined ? { target: parsed } : { target: parsed, proxyProtocol };
}

export function validateRoutes(routes: Routes): void {
  for (const [name, value] of Object.entries(routes)) resolveRoute(name, value);
}

function resolveRoutes(routes: Routes): ReadonlyMap<string, ResolvedRoute> {
  return new Map(Object.entries(routes).map(([name, value]) => [name, resolveRoute(name, value)]));
}

function secureContextFor(identity: Identity): SecureContext {
  return createSecureContext({
    key: identity.privateKey,
    cert: `${identity.certificate}\n${identity.chain}`,
    minVersion: "TLSv1.2",
  });
}

function sameNames(left: Routes, right: Routes): boolean {
  const a = Object.keys(left).sort();
  const b = Object.keys(right).sort();
  return a.length === b.length && a.every((name, index) => name === b[index]);
}

function backoff(attempt: number): number {
  const base = Math.min(
    BridgeTiming.RECONNECT_BACKOFF_MIN_MS * 2 ** Math.min(attempt, 16),
    BridgeTiming.RECONNECT_BACKOFF_MAX_MS,
  );
  return Math.round(base / 2 + Math.random() * (base / 2));
}

/** A bounded async queue; a slow consumer drops the oldest event. */
export class EventQueue implements AsyncIterable<ClientEvent> {
  private readonly values: ClientEvent[] = [];
  constructor(private readonly limit = 1024) {}
  private readonly waiters: Array<(result: IteratorResult<ClientEvent>) => void> = [];
  private ended = false;

  push(value: ClientEvent): void {
    const waiter = this.waiters.shift();
    if (waiter !== undefined) {
      waiter({ value, done: false });
      return;
    }
    this.values.push(value);
    while (this.values.length > this.limit) this.values.shift();
  }

  end(): void {
    this.ended = true;
    for (const waiter of this.waiters.splice(0)) waiter({ value: undefined, done: true });
  }

  [Symbol.asyncIterator](): AsyncIterator<ClientEvent> {
    return {
      next: (): Promise<IteratorResult<ClientEvent>> => {
        const value = this.values.shift();
        if (value !== undefined) return Promise.resolve({ value, done: false });
        if (this.ended) return Promise.resolve({ value: undefined, done: true });
        return new Promise((resolve) => this.waiters.push(resolve));
      },
    };
  }
}

export interface TunnelOptions {
  caPem?: string;
  transport?: Transport;
  onEvent?: (event: ClientEvent) => void;
  onRouteConflict?: "retry" | "fail";
  onRenewed?: (identity: Identity) => void;
}

/** A running tunnel: one bridge session at a time, reconnecting with backoff. */
export class Tunnel extends EventEmitter {
  private readonly api: API;
  private readonly options: TunnelOptions;
  private identityValue: Identity;
  private routes: Routes;
  private resolved: ReadonlyMap<string, ResolvedRoute>;
  private secureContext: SecureContext;
  private session: Session | undefined;
  private shutdown = false;
  private wake: (() => void) | undefined;
  private refreshTimer: NodeJS.Timeout | undefined;
  private current: TunnelStatus;
  private readonly queue = new EventQueue();
  private readonly transport: Transport | undefined;
  private readyResolved = false;
  private readyReject: ((error: unknown) => void) | undefined;
  private closedResolve: (() => void) | undefined;
  private closedReject: ((error: unknown) => void) | undefined;

  readonly ready: Promise<void>;
  readonly closed: Promise<void>;

  constructor(api: API, identity: Identity, routes: Routes, options: TunnelOptions = {}) {
    super();
    this.api = api;
    this.options = options;
    this.identityValue = identity;
    this.routes = { ...routes };
    this.resolved = resolveRoutes(routes);
    this.transport = options.transport;
    this.secureContext = secureContextFor(identity);
    this.current = {
      state: Object.keys(routes).length === 0 ? "waiting-routes" : "connecting",
      hostname: identity.hostname,
      routes: this.routes,
      connections: 0,
    };
    this.ready = new Promise<void>((resolve, reject) => {
      this.readyReject = reject;
      this.once("ready", resolve);
    });
    this.closed = new Promise<void>((resolve, reject) => {
      this.closedResolve = resolve;
      this.closedReject = reject;
    });
    this.ready.catch(() => undefined);
    this.closed.catch(() => undefined);
    void this.run();
    void this.refreshCertificate();
  }

  get identity(): Identity {
    return this.identityValue;
  }

  get events(): AsyncIterable<ClientEvent> {
    return this.queue;
  }

  get urls(): Readonly<Record<string, string>> {
    return publicUrls(this.routes, this.identityValue.hostname);
  }

  status(): TunnelStatus {
    return { ...this.current, routes: { ...this.current.routes } };
  }

  async waitForState(state: RuntimeState, timeoutMs = 15_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this.current.state === state) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    throw new Error(`tunnel state is ${this.current.state}, want ${state}`);
  }

  /** Starts waiting for the first attach; the constructor already opened the bridge. */
  async start(signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    const abort = () => {
      const reason = signal?.reason ?? new Error("connect aborted");
      void this.close();
      this.rejectReady(reason);
    };
    signal?.addEventListener("abort", abort, { once: true });
    try {
      await this.ready;
    } finally {
      signal?.removeEventListener("abort", abort);
    }
  }

  /**
   * Replaces the routes. Changing only targets applies to new connections
   * immediately; adding or removing names re-attaches the bridge.
   */
  async setRoutes(routes: Routes): Promise<void> {
    const resolved = resolveRoutes(routes);
    const previous = this.routes;
    this.resolved = resolved;
    this.routes = { ...routes };
    this.current.routes = this.routes;
    if (!sameNames(previous, this.routes)) this.session?.end({ type: "routes-changed" });
    this.wake?.();
  }

  close(): Promise<void> {
    if (!this.shutdown) {
      this.shutdown = true;
      clearTimeout(this.refreshTimer);
      this.session?.end({ type: "shutdown" });
      this.wake?.();
    }
    return this.closed.catch(() => undefined);
  }

  private emitEvent(event: ClientEvent): void {
    this.options.onEvent?.(event);
    this.emit("event", event);
    this.queue.push(event);
  }

  private rejectReady(error: unknown): void {
    if (this.readyResolved) return;
    this.readyResolved = true;
    this.readyReject?.(error);
  }

  private async refreshCertificate(): Promise<void> {
    if (this.shutdown) return;
    try {
      const certificate = await this.api.certificate(this.identityValue.token, this.identityValue.id);
      if (
        certificate.state.type === "ready" &&
        certificate.state.certificate !== this.identityValue.certificate
      ) {
        const renewed: Identity = {
          ...this.identityValue,
          certificate: certificate.state.certificate,
          chain: certificate.state.chain,
          certificateExpiry: certificate.state.expiry,
        };
        this.secureContext = secureContextFor(renewed);
        this.identityValue = renewed;
        this.options.onRenewed?.(renewed);
        this.emitEvent({ type: "certificate-renewed", expiry: certificate.state.expiry });
      }
    } catch {
      // Not fatal: the current certificate keeps serving; retry on the next check.
    }
    if (this.shutdown) return;
    const expiry = Date.parse(this.identityValue.certificateExpiry);
    const due = Number.isFinite(expiry) && expiry - Date.now() < RENEWAL_WINDOW_MS;
    this.refreshTimer = setTimeout(
      () => void this.refreshCertificate(),
      due ? CERTIFICATE_CHECK_DUE_MS : CERTIFICATE_CHECK_FRESH_MS,
    );
    this.refreshTimer.unref?.();
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.wake = undefined;
        resolve();
      };
      const timer = setTimeout(finish, ms);
      this.wake = finish;
    });
  }

  private async run(): Promise<void> {
    let attempt = 0;
    try {
      while (!this.shutdown) {
        if (Object.keys(this.routes).length === 0) {
          this.setStatus({ state: "waiting-routes" });
          await this.sleep(2 ** 31 - 1);
          continue;
        }
        this.setStatus({ state: "connecting" });
        this.emitEvent({ type: "connecting", attempt });
        const session = new Session(
          {
            api: this.api,
            identity: this.identityValue,
            routes: this.routes,
            transport: this.transport,
            onRouteConflict: this.options.onRouteConflict,
          },
          {
            emit: (event) => this.emitEvent(event),
            route: (route) => this.resolved.get(route),
            attached: (sessionID) => {
              this.setStatus({
                state: "connected",
                session: sessionID,
                lastError: undefined,
                connectedAt: Date.now(),
              });
              if (!this.readyResolved) {
                this.readyResolved = true;
                this.emit("ready");
              }
            },
            connections: (count) => this.setStatus({ connections: count }),
          },
          () => this.secureContext,
        );
        this.session = session;
        const end = await session.run();
        this.session = undefined;
        this.setStatus({ session: undefined, connections: 0 });

        if (end.type === "shutdown" || this.shutdown) break;
        if (end.type === "fatal") throw end.error;
        if (end.type === "routes-changed") {
          this.emitEvent({ type: "disconnected", reason: "routes changed" });
          attempt = 0;
          continue;
        }
        if (end.attached) attempt = 0;
        this.emitEvent({ type: "disconnected", reason: end.error });
        const delay = backoff(attempt);
        attempt++;
        this.setStatus({ state: "reconnecting", lastError: end.error });
        this.emitEvent({ type: "reconnecting", attempt, delayMs: delay });
        await this.sleep(delay);
      }
      this.setStatus({ state: "stopped", session: undefined, connections: 0 });
      this.emitEvent({ type: "stopped" });
      this.queue.end();
      this.closedResolve?.();
    } catch (error) {
      this.shutdown = true;
      clearTimeout(this.refreshTimer);
      const message = error instanceof Error ? error.message : String(error);
      this.setStatus({ state: "stopped", lastError: message, session: undefined, connections: 0 });
      this.emitEvent({ type: "stopped", error: message });
      this.queue.end();
      this.rejectReady(error);
      this.closedReject?.(error);
    }
  }

  private setStatus(update: Partial<TunnelStatus>): void {
    this.current = { ...this.current, ...update };
    this.emit("status", this.status());
  }
}

interface SessionOptions {
  api: API;
  identity: Identity;
  routes: Routes;
  transport: Transport | undefined;
  onRouteConflict: "retry" | "fail" | undefined;
}

interface SessionHooks {
  emit: (event: ClientEvent) => void;
  route: (route: string) => ResolvedRoute | undefined;
  attached: (session: string) => void;
  connections: (count: number) => void;
}

class Session {
  private socket: WebSocket | undefined;
  private finish: ((end: SessionEnd) => void) | undefined;
  private readonly channels = new Map<number, Channel>();
  private readonly drainWaiters: Array<(error?: Error) => void> = [];
  private drainTimer: NodeJS.Timeout | undefined;
  private heartbeat: NodeJS.Timeout | undefined;
  private attachTimeout: NodeJS.Timeout | undefined;
  private lastReceived = Date.now();
  private attached = false;

  constructor(
    private readonly options: SessionOptions,
    private readonly hooks: SessionHooks,
    private readonly secureContext: () => SecureContext,
  ) {}

  run(): Promise<SessionEnd> {
    return new Promise((resolve) => {
      this.finish = resolve;
      const url = this.options.api.connectUrl(this.options.identity.id);
      let socket: WebSocket;
      try {
        socket = this.options.transport === undefined
          ? new WebSocket(url, [this.options.api.bridgeSubprotocol], {
            headers: { "user-agent": this.options.api.userAgent },
          })
          : this.options.transport.webSocket(url, [this.options.api.bridgeSubprotocol], {
            "user-agent": this.options.api.userAgent,
          });
      } catch (error) {
        this.end({ type: "fatal", error: error instanceof Error ? error : new Error(String(error)) });
        return;
      }
      this.socket = socket;
      this.attachTimeout = setTimeout(
        () => this.end({ type: "retry", error: "bridge attach timed out", attached: false }),
        BridgeTiming.CONNECT_TIMEOUT_MS,
      );
      socket.on("open", () => {
        this.sendControl({
          type: "attach",
          token: this.options.identity.token,
          transport: "ws",
          routes: Object.keys(this.options.routes).sort(),
          client: { version: VERSION, max_conns: MAX_CONNS },
        });
      });
      socket.on("message", (data: Buffer, isBinary: boolean) => {
        this.lastReceived = Date.now();
        if (isBinary) this.onData(new Uint8Array(data));
        else this.onControl(data.toString("utf8"));
      });
      socket.on("error", (error: Error) => {
        this.end({
          type: "retry",
          error: `bridge error: ${error.message}`,
          attached: this.attached,
        });
      });
      socket.on("unexpected-response", (_request, response) => {
        this.end({
          type: "retry",
          error: `bridge upgrade failed: HTTP ${response.statusCode ?? 0}`,
          attached: false,
        });
      });
      socket.on("close", (code: number, reason: Buffer) => {
        const detail = `${code} ${reason.toString()}`.trim();
        this.end({
          type: "retry",
          error: `bridge closed: ${detail}`,
          attached: this.attached,
        });
      });
    });
  }

  end(end: SessionEnd): void {
    const finish = this.finish;
    if (finish === undefined) return;
    this.finish = undefined;
    clearTimeout(this.attachTimeout);
    clearInterval(this.heartbeat);
    clearInterval(this.drainTimer);
    for (const waiter of this.drainWaiters.splice(0)) waiter();
    for (const channel of [...this.channels.values()]) channel.destroy("bridge disconnected", false);
    this.channels.clear();
    if (this.socket !== undefined && this.socket.readyState <= WebSocket.OPEN) {
      this.socket.close(1000);
    }
    finish(end);
  }

  private onControl(text: string): void {
    let message;
    try {
      message = decodeServerMessage(JSON.parse(text));
    } catch {
      return;
    }
    if (message === null) return;
    if (!this.attached) {
      if (message.type === "attached") {
        this.attached = true;
        clearTimeout(this.attachTimeout);
        const heartbeatMs = Math.max(message.heartbeat_ms, 1_000);
        const idleTimeoutMs = Math.max(message.idle_timeout_ms, 5_000);
        this.heartbeat = setInterval(() => {
          if (Date.now() - this.lastReceived > idleTimeoutMs) {
            this.end({ type: "retry", error: "bridge idle timeout", attached: true });
            return;
          }
          this.sendControl({ type: "ping", time_sent: Date.now() });
        }, heartbeatMs);
        this.hooks.attached(message.session);
        this.hooks.emit({ type: "connected", session: message.session, routes: [...message.routes] });
      } else if (message.type === "attach_error") {
        const conflict = message.code === BridgeErrorCode.ROUTE_CONFLICT;
        if (conflict) {
          this.hooks.emit({ type: "route-conflict", routes: Object.keys(this.options.routes).sort() });
        }
        const fatal = message.code === BridgeErrorCode.BAD_TOKEN || message.code === BridgeErrorCode.CERT_NOT_READY;
        this.end(
          fatal || (conflict && this.options.onRouteConflict === "fail")
            ? { type: "fatal", error: new SelvageTunnelAttachError(message.code) }
            : { type: "retry", error: `attach failed: ${message.code}`, attached: false },
        );
      }
      return;
    }
    switch (message.type) {
      case "open":
        this.open(message.conn, message.sni, message.peer);
        return;
      case "end":
        this.channels.get(message.conn)?.endInbound();
        return;
      case "reset":
        this.channels.get(message.conn)?.destroy(message.code, false);
        return;
      case "ping":
        this.sendControl({ type: "pong", time_sent: message.time_sent });
        return;
      case "drain":
        this.end({ type: "retry", error: `server draining: ${message.reason}`, attached: true });
        return;
    }
  }

  private onData(frame: Uint8Array): void {
    const parsed = parseDataFrame(frame);
    if (parsed === null) return;
    this.channels.get(parsed.conn)?.push(parsed.payload);
  }

  private open(conn: number, sni: string, peer: string): void {
    const route = routeForSni(sni, this.options.identity.hostname);
    const resolved = route === null ? undefined : this.hooks.route(route);
    if (route === null || resolved === undefined) {
      this.sendControl({ type: "reset", conn, code: BridgeErrorCode.UNKNOWN_ROUTE });
      return;
    }
    if (this.channels.size >= MAX_CONNS) {
      this.sendControl({ type: "reset", conn, code: BridgeErrorCode.TOO_MANY_CONNECTIONS });
      return;
    }
    const preamble = resolved.proxyProtocol === undefined
      ? undefined
      : proxyHeader(resolved.proxyProtocol, peer, sni);
    const channel = new Channel(
      conn,
      route,
      resolved.target,
      preamble,
      this.secureContext(),
      this,
    );
    this.channels.set(conn, channel);
    this.hooks.connections(this.channels.size);
    this.hooks.emit({ type: "connection-opened", conn, route, peer, sni });
  }

  closed(channel: Channel, error: string | undefined): void {
    if (this.channels.get(channel.conn) !== channel) return;
    this.channels.delete(channel.conn);
    this.hooks.connections(this.channels.size);
    this.hooks.emit({
      type: "connection-closed",
      conn: channel.conn,
      route: channel.route,
      ...(error === undefined ? {} : { error }),
    });
  }

  sendControl(message: unknown): void {
    if (this.socket?.readyState === WebSocket.OPEN) this.socket.send(JSON.stringify(message));
  }

  /** Sends data for a connection; `done` runs once the WebSocket can take more. */
  sendData(conn: number, data: Uint8Array, done: (error?: Error) => void): void {
    const socket = this.socket;
    if (this.finish === undefined || socket?.readyState !== WebSocket.OPEN) {
      done(new Error("bridge closed"));
      return;
    }
    try {
      for (let offset = 0; offset < data.byteLength; offset += 32 * 1024) {
        socket.send(buildDataFrame(conn, data.subarray(offset, offset + 32 * 1024)));
      }
    } catch (error) {
      done(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    if (socket.bufferedAmount < HIGH_WATER_MARK) {
      done();
      return;
    }
    this.drainWaiters.push(done);
    this.drainTimer ??= setInterval(() => {
      if (this.socket !== undefined && this.socket.bufferedAmount > LOW_WATER_MARK && this.finish !== undefined) return;
      clearInterval(this.drainTimer);
      this.drainTimer = undefined;
      for (const waiter of this.drainWaiters.splice(0)) waiter();
    }, 5);
    this.drainTimer.unref?.();
  }
}

/** Terminates TLS for one public connection and forwards it to the route target. */
class Channel {
  readonly conn: number;
  readonly route: string;
  private readonly raw: Duplex;
  private readonly tls: TLSSocket;
  private upstream: Socket | undefined;
  private done = false;

  constructor(
    conn: number,
    route: string,
    target: { host: string; port: number },
    preamble: Uint8Array | undefined,
    secureContext: SecureContext,
    private readonly session: Session,
  ) {
    this.conn = conn;
    this.route = route;
    this.raw = new Duplex({
      allowHalfOpen: true,
      read() {},
      write: (chunk: Uint8Array, _encoding, callback) => {
        this.session.sendData(conn, chunk, callback);
      },
      final: (callback) => {
        this.session.sendControl({ type: "end", conn });
        callback();
      },
    });
    this.tls = new TLSSocket(this.raw as unknown as Socket, {
      isServer: true,
      secureContext,
    });
    this.tls.on("secure", () => {
      const upstream = netConnect({ host: target.host, port: target.port, allowHalfOpen: true });
      this.upstream = upstream;
      upstream.setNoDelay(true);
      if (preamble !== undefined) upstream.write(preamble);
      upstream.on("error", (error) =>
        this.destroy(
          upstream.connecting
            ? BridgeErrorCode.UPSTREAM_CONNECT_FAILED
            : BridgeErrorCode.UPSTREAM_IO_ERROR,
          true,
          error.message,
        ),
      );
      this.tls.pipe(upstream);
      upstream.pipe(this.tls);
    });
    this.tls.on("error", (error) =>
      this.destroy(BridgeErrorCode.UPSTREAM_IO_ERROR, true, error.message),
    );
    this.tls.on("close", () => this.finish(undefined));
  }

  push(payload: Uint8Array): void {
    if (this.done) return;
    if (this.raw.readableLength > STALLED_CHANNEL_BYTES) {
      this.destroy(BridgeErrorCode.UPSTREAM_IO_ERROR, true, "local connection stalled");
      return;
    }
    this.raw.push(payload);
  }

  endInbound(): void {
    if (!this.done) this.raw.push(null);
  }

  /** Aborts the connection, optionally telling the server. */
  destroy(code: string, notify = true, error = code): void {
    if (this.done) return;
    if (notify) this.session.sendControl({ type: "reset", conn: this.conn, code });
    this.finish(error);
  }

  private finish(error: string | undefined): void {
    if (this.done) return;
    this.done = true;
    this.upstream?.destroy();
    this.tls.destroy();
    this.raw.destroy();
    this.session.closed(this, error);
  }
}
