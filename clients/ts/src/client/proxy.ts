import { Agent as HttpAgent } from "node:http";
import { Agent as HttpsAgent } from "node:https";
import * as Net from "node:net";
import * as Tls from "node:tls";
import { Buffer } from "node:buffer";
import { WebSocket } from "ws";
import { loadBrand } from "../brand.js";

/** Proxy URL schemes the SDK connects through. */
const SCHEMES = new Set(["http:", "https:"]);

type Env = Readonly<Record<string, string | undefined>>;

/**
 * Parses a proxy URL, taking a value without a scheme as `http://` like curl.
 * `source` names where the value came from; errors never include the URL,
 * which may carry credentials.
 */
export function parseProxy(value: string, source: string): URL {
  const trimmed = value.trim();
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`);
  } catch {
    throw new Error(`${source} is not a valid proxy URL`);
  }
  if (!SCHEMES.has(url.protocol)) {
    throw new Error(
      `${source} uses an unsupported proxy scheme '${url.protocol.slice(0, -1)}': ${loadBrand().displayName} connects through http:// and https:// proxies`,
    );
  }
  return url;
}

const secure = (url: URL) => url.protocol === "https:" || url.protocol === "wss:";

function sameAddress(entry: string, host: string): boolean {
  const [address, bits] = entry.split("/", 2) as [string, string | undefined];
  const family = Net.isIP(address);
  if (family === 0 || Net.isIP(host) !== family) return false;
  const type = family === 4 ? "ipv4" : "ipv6";
  const list = new Net.BlockList();
  if (bits === undefined) list.addAddress(address, type);
  else if (/^\d+$/.test(bits)) list.addSubnet(address, Number(bits), type);
  else return false;
  return list.check(host, type);
}

/**
 * Whether `NO_PROXY` exempts `url`: comma or space separated entries, each
 * `*`, a domain that also covers its subdomains (a leading `.` or `*.` is
 * optional), an IP address or CIDR range, optionally with `:port`.
 */
export function bypassesProxy(url: URL, noProxy: string): boolean {
  const host = url.hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
  const port = url.port === "" ? (secure(url) ? 443 : 80) : Number(url.port);
  for (const raw of noProxy.toLowerCase().split(/[\s,]+/)) {
    if (raw === "") continue;
    if (raw === "*") return true;
    let entry = raw;
    let entryPort: number | undefined;
    const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(raw);
    if (bracketed) {
      entry = bracketed[1]!;
      entryPort = bracketed[2] === undefined ? undefined : Number(bracketed[2]);
    } else {
      const parts = raw.split(":");
      if (parts.length === 2 && /^\d+$/.test(parts[1]!)) {
        entry = parts[0]!;
        entryPort = Number(parts[1]);
      }
    }
    if (entryPort !== undefined && entryPort !== port) continue;
    if (sameAddress(entry, host)) return true;
    const domain = entry.replace(/^\*?\./, "");
    if (domain !== "" && (host === domain || host.endsWith(`.${domain}`))) return true;
  }
  return false;
}

/**
 * The proxy the environment selects for `url`: `HTTPS_PROXY` for `https:`
 * and `wss:`, `HTTP_PROXY` for `http:` and `ws:`, then `ALL_PROXY` (each
 * upper case first), unless `NO_PROXY` exempts the host.
 */
export function proxyFromEnv(url: URL, env: Env): URL | undefined {
  const names = secure(url)
    ? ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    : ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
  const name = names.find((candidate) => env[candidate]?.trim());
  if (name === undefined) return undefined;
  if (bypassesProxy(url, env.NO_PROXY || env.no_proxy || "")) return undefined;
  return parseProxy(env[name]!, name);
}

function proxyAuthorization(proxy: URL): string | undefined {
  if (proxy.username === "" && proxy.password === "") return undefined;
  let username: string;
  let password: string;
  try {
    username = decodeURIComponent(proxy.username);
    password = decodeURIComponent(proxy.password);
  } catch {
    throw new Error("The proxy URL has invalid credentials");
  }
  return `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;
}

/** Opens a connection to `proxy`, sends CONNECT, and returns the tunnel socket. */
function connectThroughProxy(
  proxy: URL,
  targetHost: string,
  targetPort: number,
  callback: (error: Error | null, socket?: Net.Socket) => void,
): void {
  const proxySecure = proxy.protocol === "https:";
  const proxyHost = proxy.hostname.replace(/^\[(.*)\]$/, "$1");
  const proxyPort = proxy.port === "" ? (proxySecure ? 443 : 80) : Number(proxy.port);
  let auth: string | undefined;
  try {
    auth = proxyAuthorization(proxy);
  } catch (error) {
    callback(error as Error);
    return;
  }
  const raw = proxySecure
    ? Tls.connect({ host: proxyHost, port: proxyPort, servername: proxyHost })
    : Net.connect({ host: proxyHost, port: proxyPort });
  const fail = (error: Error) => {
    raw.destroy();
    callback(error);
  };
  raw.once("error", fail);
  const connected = proxySecure ? "secureConnect" : "connect";
  raw.once(connected, () => {
    const authority = `${targetHost.includes(":") ? `[${targetHost}]` : targetHost}:${targetPort}`;
    const lines = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      ...(auth === undefined ? [] : [`Proxy-Authorization: ${auth}`]),
      "",
      "",
    ];
    raw.write(lines.join("\r\n"));

    let head = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) {
        if (head.length > 64 * 1024) fail(new Error("The proxy response is too large"));
        return;
      }
      raw.off("data", onData);
      const statusLine = head.subarray(0, head.indexOf("\r\n")).toString("latin1");
      const match = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(statusLine);
      if (match === null || Number(match[1]) < 200 || Number(match[1]) >= 300) {
        fail(new Error(`The proxy refused the CONNECT request${match === null ? "" : `: HTTP ${match[1]}`}`));
        return;
      }
      const rest = head.subarray(end + 4);
      if (rest.length > 0) raw.unshift(rest);
      callback(null, raw);
    };
    raw.on("data", onData);
  });
}

type Agent = HttpAgent | HttpsAgent;

function makeAgent(proxy: URL, targetSecure: boolean): Agent {
  const agent = targetSecure ? new HttpsAgent({ keepAlive: true }) : new HttpAgent({ keepAlive: true });
  (agent as unknown as { createConnection: unknown }).createConnection = (
    options: {
      host?: string;
      hostname?: string;
      port?: number | string;
      servername?: string;
      ca?: string | Buffer | Array<string | Buffer>;
      rejectUnauthorized?: boolean;
    },
    callback: (error: Error | null, socket?: Net.Socket) => void,
  ) => {
    const host = options.host ?? options.hostname;
    if (host === undefined) {
      callback(new Error("The proxy target has no host"));
      return undefined;
    }
    const port = Number(options.port);
    connectThroughProxy(proxy, host, port, (error, socket) => {
      if (error !== null || socket === undefined) {
        callback(error);
        return;
      }
      if (!targetSecure) {
        callback(null, socket);
        return;
      }
      const tls = Tls.connect({
        socket,
        servername: options.servername ?? host,
        ...(options.ca === undefined ? {} : { ca: options.ca }),
        ...(options.rejectUnauthorized === undefined ? {} : { rejectUnauthorized: options.rejectUnauthorized }),
      });
      let settled = false;
      const fail = (cause: Error) => {
        if (settled) return;
        settled = true;
        callback(cause);
      };
      tls.on("error", fail);
      tls.once("secureConnect", () => {
        if (settled) return;
        settled = true;
        callback(null, tls);
      });
    });
    return undefined;
  };
  return agent;
}

/** How the SDK reaches the API and the bridge. */
export interface Transport {
  /** The HTTP(S) agent to use for `url`, or undefined for a direct connection. */
  agentFor(url: URL): Agent | undefined;
  /** Opens the bridge WebSocket, through the selected proxy when there is one. */
  webSocket(url: URL, protocols: string[], headers: Record<string, string>): WebSocket;
}

/**
 * Chooses a transport for `proxy` when given, else the proxy the environment
 * selects per URL. Throws when `proxy` is not usable.
 */
export function makeTransport(
  proxy?: string,
  env: Env = process.env,
  caPem?: string,
): Transport {
  const explicit = proxy === undefined ? undefined : parseProxy(proxy, "The proxy option");
  const agents = new Map<string, Agent>();
  const selected = (url: URL): URL | undefined => explicit ?? proxyFromEnv(url, env);
  return {
    agentFor(url: URL): Agent | undefined {
      const chosen = selected(url);
      if (chosen === undefined) return undefined;
      const targetSecure = secure(url);
      const key = `${chosen.href}|${targetSecure ? "https" : "http"}`;
      let agent = agents.get(key);
      if (agent === undefined) {
        agent = makeAgent(chosen, targetSecure);
        agents.set(key, agent);
      }
      return agent;
    },
    webSocket(url: URL, protocols: string[], headers: Record<string, string>): WebSocket {
      const agent = this.agentFor(url);
      return new WebSocket(url, protocols, {
        headers,
        ...(agent === undefined ? {} : { agent }),
        ...(caPem === undefined ? {} : { ca: caPem }),
      });
    },
  };
}
