import { isIPv4, isIPv6 } from "node:net";
import type { ProxyProtocol } from "./routes.js";

export type ProxyProtocolVersion = ProxyProtocol;

export const VERSIONS: ReadonlyArray<ProxyProtocol> = ["v1", "v2"];

export function isVersion(value: unknown): value is ProxyProtocol {
  return value === "v1" || value === "v2";
}

/** The public port every visitor connected to. */
export const PUBLIC_PORT = 443;
export const V2_SIGNATURE = Uint8Array.from([
  0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
]);

export interface Peer {
  address: string;
  port: number;
}

const IPV4 = /^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/;

function ipv4(value: string): string | null {
  return IPV4.test(value) && isIPv4(value) ? value : null;
}

function mappedIPv4(address: string): string | null {
  if (!address.startsWith("::ffff:")) return null;
  const tail = address.slice(7);
  const dotted = ipv4(tail);
  if (dotted !== null) return dotted;
  const groups = tail.split(":");
  if (groups.length !== 2) return null;
  const high = Number.parseInt(groups[0]!, 16);
  const low = Number.parseInt(groups[1]!, 16);
  if (!Number.isFinite(high) || !Number.isFinite(low)) return null;
  return [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".");
}

function ipv6(value: string): string | null {
  if (value.includes("%") || !value.includes(":") || !isIPv6(value)) return null;
  try {
    const normalized = new URL(`http://[${value}]`).hostname.slice(1, -1);
    return mappedIPv4(normalized) ?? normalized;
  } catch {
    return null;
  }
}

function port(value: string): number | null {
  if (!/^[0-9]{1,5}$/.test(value)) return null;
  const parsed = Number(value);
  return parsed <= 65535 ? parsed : null;
}

/** Parse `ipv4:port`, `[ipv6]:port`, or a bare address (port 0). */
export function parsePeer(value: string): Peer | null {
  const bare4 = ipv4(value);
  if (bare4 !== null) return { address: bare4, port: 0 };
  const bare6 = ipv6(value);
  if (bare6 !== null) return { address: bare6, port: 0 };

  if (value.startsWith("[")) {
    const end = value.indexOf("]:");
    if (end < 0) return null;
    const address = ipv6(value.slice(1, end));
    const parsedPort = port(value.slice(end + 2));
    return address !== null && parsedPort !== null ? { address, port: parsedPort } : null;
  }
  const separator = value.lastIndexOf(":");
  if (separator < 0) return null;
  const address = ipv4(value.slice(0, separator));
  const parsedPort = port(value.slice(separator + 1));
  return address !== null && parsedPort !== null ? { address, port: parsedPort } : null;
}

function ipv4Bytes(address: string): number[] {
  return address.split(".").map((part) => Number(part));
}

function ipv6Bytes(address: string): number[] {
  const [head, tail] = address.split("::");
  const left = head === undefined || head === "" ? [] : head.split(":");
  const right = tail === undefined || tail === "" ? [] : tail.split(":");
  const fill = 8 - left.length - right.length;
  const groups = [...left, ...Array<string>(Math.max(fill, 0)).fill("0"), ...right];
  const bytes: number[] = [];
  for (const group of groups) {
    const value = Number.parseInt(group === "" ? "0" : group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

function appendUint16(out: number[], value: number): void {
  out.push((value >> 8) & 0xff, value & 0xff);
}

/** Formats an address the way PROXY v1 expects; IPv6 is compressed. */
export function formatAddress(address: string): string {
  if (ipv4(address) !== null) return address;
  try {
    return new URL(`http://[${address}]`).hostname.slice(1, -1);
  } catch {
    return address;
  }
}

/** Build the PROXY protocol v1/v2 header; unknown peers use UNKNOWN/local. */
export function proxyHeader(version: ProxyProtocol, peer: string, sni: string): Uint8Array {
  const parsed = parsePeer(peer);
  if (version === "v1") {
    if (parsed === null) return new TextEncoder().encode("PROXY UNKNOWN\r\n");
    if (ipv4(parsed.address) !== null) {
      return new TextEncoder().encode(`PROXY TCP4 ${parsed.address} 0.0.0.0 ${parsed.port} ${PUBLIC_PORT}\r\n`);
    }
    return new TextEncoder().encode(`PROXY TCP6 ${formatAddress(parsed.address)} :: ${parsed.port} ${PUBLIC_PORT}\r\n`);
  }

  let command = 0x20;
  let family = 0x00;
  const body: number[] = [];
  if (parsed !== null) {
    if (ipv4(parsed.address) !== null) {
      command = 0x21;
      family = 0x11;
      body.push(...ipv4Bytes(parsed.address), 0, 0, 0, 0);
    } else {
      command = 0x21;
      family = 0x21;
      body.push(...ipv6Bytes(parsed.address), ...Array<number>(16).fill(0));
    }
    appendUint16(body, parsed.port);
    appendUint16(body, PUBLIC_PORT);
  }
  const sniBytes = new TextEncoder().encode(sni);
  if (sni !== "" && sniBytes.length <= 255) {
    body.push(0x02);
    appendUint16(body, sniBytes.length);
    body.push(...sniBytes);
  }
  const out = [...V2_SIGNATURE, command, family];
  appendUint16(out, body.length);
  out.push(...body);
  return Uint8Array.from(out);
}
