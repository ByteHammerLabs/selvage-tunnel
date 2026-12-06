import { readFileSync } from "node:fs";
import { URL } from "node:url";
import { loadBrand, renderBrand, type Brand } from "../brand.js";
import { API, APIError } from "./api.js";
import { generateKeyAndCSR } from "./csr.js";
import { SelvageTunnelClientError } from "./errors.js";
import { makeTransport, type Transport } from "./proxy.js";
import { Storage } from "./storage.js";
import { Tunnel, validateRoutes, type TunnelOptions } from "./tunnel.js";
import type {
  ConnectOptions,
  Identity,
  PendingIdentity,
  ProgressOptions,
  Routes,
  StoredTunnel,
} from "./types.js";

export interface ClientOptions {
  /** The API to use; defaults to the profile's `<ENV_PREFIX>_API`, then `default_api`. */
  api?: URL;
  storage?: Storage;
  /** A custom CA PEM file for the API and bridge (development/local CA). */
  caCert?: string;
  /** An `http://` or `https://` proxy URL; overrides the environment. */
  proxy?: string;
  pollIntervalMs?: number;
  certificateTimeoutMs?: number;
  /** Test seam; defaults to a real timer. */
  sleep?: (milliseconds: number) => Promise<void>;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(done, ms);
    function done() {
      signal?.removeEventListener("abort", aborted);
      resolve();
    }
    function aborted() {
      clearTimeout(timer);
      reject(signal?.reason);
    }
    signal?.addEventListener("abort", aborted, { once: true });
  });
}

function isTransient(cause: unknown): boolean {
  if (cause instanceof APIError) return cause.status === 429 || cause.status >= 500;
  const code = (cause as NodeJS.ErrnoException | undefined)?.code;
  return code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "ETIMEDOUT";
}

function describeError(cause: unknown): string | undefined {
  if (cause instanceof APIError) {
    return cause.tag === "HttpError" ? cause.message.replace(/^HttpError:\s*/, "") : cause.message;
  }
  if (cause instanceof Error) return cause.message;
  if (typeof cause === "string") return cause;
  return undefined;
}

function clientError(message: string, cause: unknown): SelvageTunnelClientError {
  const detail = describeError(cause);
  return new SelvageTunnelClientError(detail === undefined ? message : `${message}: ${detail}`, {
    cause,
    ...(cause instanceof SelvageTunnelClientError && cause.code !== undefined ? { code: cause.code } : {}),
  });
}

function tunnelError(message: string, cause: unknown): SelvageTunnelClientError {
  const detail = describeError(cause);
  return new SelvageTunnelClientError(detail === undefined ? message : `${message}: ${detail}`, {
    cause,
    ...(cause instanceof SelvageTunnelClientError && cause.code !== undefined ? { code: cause.code } : {}),
  });
}

/** Whether a saved certificate is still valid; an unparsable expiry is treated as expired. */
function certificateIsValid(identity: Identity): boolean {
  const expiry = Date.parse(identity.certificateExpiry);
  return Number.isFinite(expiry) && expiry > Date.now();
}

export class Client {
  readonly api: API;
  readonly storage: Storage;
  private readonly pollIntervalMs: number;
  private readonly certificateTimeoutMs: number;
  private readonly transport: Transport;
  private readonly tunnels = new Set<Tunnel>();

  constructor(options: ClientOptions = {}) {
    const brand: Brand = loadBrand();
    this.storage = options.storage ?? Storage.default(brand);
    let caPem: string | undefined;
    if (options.caCert !== undefined) caPem = readFileSync(options.caCert, "utf8");
    else {
      const caCert = process.env[`${brand.envPrefix}_CA_CERT`];
      if (caCert !== undefined) caPem = readFileSync(caCert, "utf8");
    }
    try {
      this.transport = makeTransport(options.proxy, process.env, caPem);
    } catch (error) {
      throw new SelvageTunnelClientError(error instanceof Error ? error.message : String(error), { cause: error });
    }
    const rawApi = options.api?.toString() ?? process.env[`${brand.envPrefix}_API`] ?? brand.defaultApi;
    if (rawApi === undefined || rawApi === "") {
      throw new SelvageTunnelClientError(renderBrand(brand.noApiError, brand));
    }
    const base = options.api ?? new URL(rawApi);
    this.api = new API(base, {
      ...(caPem === undefined ? {} : { caPem }),
      userAgent: brand.sdkUserAgent,
      bridgeSubprotocol: brand.protocol.bridgeSubprotocol,
      transport: this.transport,
      ...(options.sleep === undefined ? {} : { sleep: options.sleep }),
    });
    this.pollIntervalMs = options.pollIntervalMs ?? 2_000;
    this.certificateTimeoutMs = options.certificateTimeoutMs ?? 60_000;
  }

  async get(profile: string): Promise<Identity | null> {
    return this.storage.load(profile);
  }

  async profiles(): Promise<string[]> {
    return this.storage.profiles();
  }

  async list(): Promise<StoredTunnel[]> {
    return this.storage.list();
  }

  async pending(profile: string): Promise<PendingIdentity | null> {
    return this.storage.loadPending(profile);
  }

  async resume(profile: string, options: ProgressOptions & { signal?: AbortSignal } = {}): Promise<Identity | null> {
    const pending = await this.storage.loadPending(profile);
    if (pending === null) return null;
    options.onProgress?.("resuming-certificate");
    return this.complete(profile, pending, options);
  }

  /** Create a tunnel, save pending state, bind the CSR and wait for the certificate. */
  async create(profile: string, options: ProgressOptions & { signal?: AbortSignal } = {}): Promise<Identity> {
    if ((await this.storage.load(profile)) !== null) {
      throw new Error(`profile '${profile}' already has a tunnel`);
    }
    const pending = await this.storage.loadPending(profile);
    if (pending !== null) {
      options.onProgress?.("resuming-certificate");
      return this.complete(profile, pending, options);
    }
    options.onProgress?.("creating-tunnel");
    let created;
    try {
      created = await this.api.create();
    } catch (error) {
      throw clientError("Failed to create tunnel", error);
    }
    options.onProgress?.("generating-key");
    const generated = await generateKeyAndCSR(created.tunnel.hostname);
    options.onProgress?.("generating-csr");
    const next: PendingIdentity = {
      id: created.tunnel.id,
      hostname: created.tunnel.hostname,
      token: created.token,
      privateKey: generated.privateKey,
      csr: generated.csr,
    };
    await this.storage.savePending(profile, next);
    return this.complete(profile, next, options);
  }

  /** Reconcile a saved identity with the API; returns the stored identity if still ready. */
  async ensure(
    profile: string,
    options: ProgressOptions & { signal?: AbortSignal } = {},
  ): Promise<Identity> {
    const existing = await this.storage.load(profile);
    if (existing === null) return this.create(profile, options);
    options.onProgress?.("checking-certificate");
    let certificate;
    try {
      certificate = await this.api.certificate(existing.token, existing.id);
    } catch (error) {
      if (isTransient(error) && certificateIsValid(existing)) {
        options.onProgress?.("ready");
        return existing;
      }
      throw clientError("Failed to read certificate", error);
    }
    if (certificate.state.type === "ready" && certificate.state.certificate !== existing.certificate) {
      const renewed: Identity = {
        ...existing,
        certificate: certificate.state.certificate,
        chain: certificate.state.chain,
        certificateExpiry: certificate.state.expiry,
      };
      options.onProgress?.("saving-identity");
      await this.storage.save(profile, renewed);
      options.onProgress?.("ready");
      return renewed;
    }
    if (certificate.state.type !== "failed") {
      options.onProgress?.("ready");
      return existing;
    }
    options.onProgress?.("generating-key");
    const generated = await generateKeyAndCSR(existing.hostname);
    options.onProgress?.("generating-csr");
    const pending: PendingIdentity = {
      id: existing.id,
      hostname: existing.hostname,
      token: existing.token,
      privateKey: generated.privateKey,
      csr: generated.csr,
    };
    await this.storage.savePending(profile, pending);
    return this.complete(profile, pending, options);
  }

  /** Start a tunnel, creating or renewing its identity first. */
  async connect(
    profile: string,
    routes: Routes,
    options: ConnectOptions = {},
  ): Promise<Tunnel> {
    validateRoutes(routes);
    options.signal?.throwIfAborted();
    const identity = await this.ensure(profile, {
      ...(options.onProgress === undefined ? {} : { onProgress: options.onProgress }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    options.signal?.throwIfAborted();
    const tunnelOptions: TunnelOptions = {
      ...(this.api.caPem === undefined ? {} : { caPem: this.api.caPem }),
      transport: this.transport,
      ...(options.onEvent === undefined ? {} : { onEvent: options.onEvent }),
      ...(options.onRouteConflict === undefined ? {} : { onRouteConflict: options.onRouteConflict }),
      onRenewed: (renewed) => {
        void this.storage.save(profile, renewed);
      },
    };
    const tunnel = new Tunnel(this.api, identity, routes, tunnelOptions);
    this.tunnels.add(tunnel);
    void tunnel.closed.finally(() => this.tunnels.delete(tunnel)).catch(() => undefined);
    try {
      await tunnel.start(options.signal);
    } catch (error) {
      await tunnel.close();
      if (options.signal?.aborted) throw options.signal.reason;
      throw tunnelError("Failed to connect tunnel", error);
    }
    options.signal?.addEventListener("abort", () => void tunnel.close(), { once: true });
    return tunnel;
  }

  async remove(profile: string): Promise<void> {
    const identity = await this.storage.load(profile);
    if (identity === null) return;
    try {
      await this.api.remove(identity.token, identity.id);
    } catch (error) {
      // The server already deleted it (for example, the profile expired).
      if (!(error instanceof APIError && error.status === 404)) {
        throw clientError("Failed to remove tunnel", error);
      }
    }
    await this.storage.remove(profile);
  }

  async dispose(): Promise<void> {
    await Promise.all([...this.tunnels].map((tunnel) => tunnel.close()));
  }

  private async complete(
    profile: string,
    pending: PendingIdentity,
    options: ProgressOptions & { signal?: AbortSignal },
  ): Promise<Identity> {
    options.signal?.throwIfAborted();
    options.onProgress?.("requesting-certificate");
    try {
      await this.api.bindCertificate(pending.token, pending.id, pending.csr);
    } catch (error) {
      if (!(error instanceof APIError && error.tag === "CertificateInProgressError")) {
        throw clientError("Failed to start certificate issuance", error);
      }
    }
    const deadline = Date.now() + this.certificateTimeoutMs;
    for (;;) {
      options.signal?.throwIfAborted();
      options.onProgress?.("waiting-certificate");
      let certificate;
      try {
        certificate = await this.api.certificate(pending.token, pending.id);
      } catch (error) {
        throw clientError("Failed to read certificate", error);
      }
      if (certificate.state.type === "ready") {
        const identity: Identity = {
          id: pending.id,
          hostname: pending.hostname,
          token: pending.token,
          privateKey: pending.privateKey,
          certificate: certificate.state.certificate,
          chain: certificate.state.chain,
          certificateExpiry: certificate.state.expiry,
        };
        options.onProgress?.("saving-identity");
        await this.storage.save(profile, identity);
        options.onProgress?.("ready");
        return identity;
      }
      if (certificate.state.type === "failed") {
        throw new SelvageTunnelClientError(`certificate issuance failed: ${certificate.state.reason}`);
      }
      if (Date.now() >= deadline) throw new SelvageTunnelClientError("timed out waiting for the certificate");
      await sleep(this.pollIntervalMs, options.signal);
    }
  }
}
