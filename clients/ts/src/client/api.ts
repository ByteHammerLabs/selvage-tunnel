import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { URL } from "node:url";
import {
  RETRIES,
  retryDelayMs,
  retryableStatus,
  statusMessage,
  type Repeat,
} from "../protocol/api-retry.js";
import { loadBrand } from "../brand.js";
import { apiErrorSchema } from "../protocol/api-errors.js";
import {
  certificateInfoSchema,
  type CertificateInfo,
} from "../protocol/certificate.js";
import {
  bindCertificateRequestSchema,
  createTunnelResponseSchema,
  tunnelInfoSchema,
  type CreateTunnelResponse,
  type TunnelInfo,
} from "../protocol/tunnel.js";
import type { Transport } from "./proxy.js";

export class APIError extends Error {
  readonly status: number;
  readonly tag: string;

  constructor(status: number, tag: string, message: string) {
    super(`${tag}: ${message} (HTTP ${status})`);
    this.name = "APIError";
    this.status = status;
    this.tag = tag;
  }
}

export interface APIOptions {
  caPem?: string;
  userAgent?: string;
  bridgeSubprotocol?: string;
  sleep?: (milliseconds: number) => Promise<void>;
  transport?: Transport;
}

interface Reply {
  status: number;
  body: string;
  headers: IncomingHttpHeaders;
}

const defaultSleep = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, milliseconds));

/** Fetch errors that mean the request never reached the API. */
const CONNECT_ERRORS = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "FailedToOpenSocket",
  "UND_ERR_CONNECT_TIMEOUT",
]);

function errorFromReply(reply: Reply): APIError {
  let parsed: unknown;
  try {
    parsed = JSON.parse(reply.body);
  } catch {
    parsed = undefined;
  }
  const error = apiErrorSchema.safeParse(parsed);
  if (error.success) return new APIError(reply.status, error.data._tag, error.data.message);
  return new APIError(reply.status, "HttpError", statusMessage(reply.status, reply.body));
}

/** HTTP API client. No Effect, no Bun; uses node:http/https so a custom CA works. */
export class API {
  readonly base: URL;
  readonly caPem: string | undefined;
  readonly userAgent: string;
  readonly bridgeSubprotocol: string;
  readonly transport: Transport | undefined;
  private readonly sleep: (milliseconds: number) => Promise<void>;

  constructor(base: URL, options: APIOptions = {}) {
    this.base = base;
    this.caPem = options.caPem;
    const brand = loadBrand();
    this.userAgent = options.userAgent ?? brand.sdkUserAgent;
    this.bridgeSubprotocol = options.bridgeSubprotocol ?? brand.protocol.bridgeSubprotocol;
    this.sleep = options.sleep ?? defaultSleep;
    this.transport = options.transport;
  }

  /** ws:// or wss:// URL for the bridge, matching the API scheme. */
  connectUrl(id: string): URL {
    const url = new URL(`/api/tunnel/${encodeURIComponent(id)}/connect`, this.base);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    return url;
  }

  async create(): Promise<CreateTunnelResponse> {
    const reply = await this.request("POST", "/api/tunnel", null, {}, "once");
    return createTunnelResponseSchema.parse(JSON.parse(reply.body));
  }

  async get(token: string, id: string): Promise<TunnelInfo> {
    const reply = await this.request("GET", `/api/tunnel/${encodeURIComponent(id)}`, token, null, "idempotent");
    return tunnelInfoSchema.parse(JSON.parse(reply.body));
  }

  async bindCertificate(token: string, id: string, csr: string): Promise<CertificateInfo> {
    const payload = bindCertificateRequestSchema.parse({ csr });
    const reply = await this.request(
      "POST",
      `/api/tunnel/${encodeURIComponent(id)}/certificate`,
      token,
      payload,
      "idempotent",
    );
    return certificateInfoSchema.parse(JSON.parse(reply.body));
  }

  async certificate(token: string, id: string): Promise<CertificateInfo> {
    const reply = await this.request(
      "GET",
      `/api/tunnel/${encodeURIComponent(id)}/certificate`,
      token,
      null,
      "idempotent",
    );
    return certificateInfoSchema.parse(JSON.parse(reply.body));
  }

  async remove(token: string, id: string): Promise<void> {
    await this.request("DELETE", `/api/tunnel/${encodeURIComponent(id)}`, token, null, "once");
  }

  private async request(
    method: string,
    path: string,
    token: string | null,
    body: unknown,
    repeat: Repeat,
  ): Promise<Reply> {
    const url = new URL(path, this.base);
    const agent = this.transport?.agentFor(url);
    const payload = body === null ? undefined : JSON.stringify(body);
    for (let attempt = 0; ; attempt++) {
      let reply: Reply;
      try {
        reply = await this.once(url, method, token, payload, agent);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        const beforeConnection = code !== undefined && CONNECT_ERRORS.has(code);
        if (attempt >= RETRIES || !(repeat === "idempotent" || beforeConnection)) throw error;
        await this.sleep(this.delay(attempt));
        continue;
      }
      if (reply.status < 400) return reply;
      if (attempt >= RETRIES || !retryableStatus(reply.status, repeat)) throw errorFromReply(reply);
      await this.sleep(this.delay(attempt, reply.headers["retry-after"]));
    }
  }

  private delay(attempt: number, retryAfter?: string | string[]): number {
    const value = Array.isArray(retryAfter) ? retryAfter[0] : retryAfter;
    const [minimum, maximum] = retryDelayMs(attempt, value);
    return maximum > minimum ? minimum + Math.floor(Math.random() * (maximum - minimum + 1)) : minimum;
  }

  private once(
    url: URL,
    method: string,
    token: string | null,
    payload: string | undefined,
    agent: import("node:http").Agent | undefined,
  ): Promise<Reply> {
    const secure = url.protocol === "https:";
    const headers: Record<string, string> = {
      "user-agent": this.userAgent,
      accept: "application/json",
    };
    if (token !== null) headers.authorization = `Bearer ${token}`;
    if (payload !== undefined) headers["content-type"] = "application/json";
    const options = {
      method,
      headers,
      timeout: 30_000,
      ...(agent === undefined ? {} : { agent }),
      ...(secure && this.caPem !== undefined ? { ca: this.caPem } : {}),
    };
    return new Promise((resolve, reject) => {
      const request = (secure ? httpsRequest : httpRequest)(url, options, (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 1024 * 1024) {
            request.destroy(new Error("API response body is too large"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => resolve({
          status: response.statusCode ?? 0,
          body: Buffer.concat(chunks).toString("utf8"),
          headers: response.headers,
        }));
      });
      request.on("timeout", () => request.destroy(new Error("API request timed out")));
      request.on("error", reject);
      if (payload !== undefined) request.write(payload);
      request.end();
    });
  }
}
