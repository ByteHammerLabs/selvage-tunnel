export const ROOT_ROUTE = "@";

export const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const LABEL = LABEL_PATTERN;

export function asciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (character) =>
    String.fromCharCode(character.charCodeAt(0) + 32),
  );
}

export function isValidRoute(value: string): boolean {
  return value === ROOT_ROUTE || LABEL.test(value);
}

export function isValidProfile(value: string): boolean {
  return LABEL.test(value);
}

/** The public hostname of a route: `<route>.<hostname>`, or `<hostname>` for `@`. */
export function publicHostname(route: string, hostname: string): string {
  return route === ROOT_ROUTE ? hostname : `${route}.${hostname}`;
}

/** The route a TLS SNI names under `hostname`, or null. */
export function routeForSni(sni: string, hostname: string): string | null {
  const name = asciiLower(sni);
  const host = asciiLower(hostname);
  if (name === host) return ROOT_ROUTE;
  if (!name.endsWith(host)) return null;
  const prefix = name.slice(0, -host.length);
  if (!prefix.endsWith(".")) return null;
  const route = prefix.slice(0, -1);
  return LABEL.test(route) ? route : null;
}

export interface ParsedTarget {
  host: string;
  port: number;
}

/** `host:port` with a non-zero port; IPv6 hosts use `[::1]:443`. */
export function parseTarget(value: string): ParsedTarget | null {
  const separator = value.lastIndexOf(":");
  if (separator < 0) return null;
  const rawHost = value.slice(0, separator);
  // Rust u16::from_str accepts one leading '+', and upstream parse_target uses
  // it; Go accepts the same. No other sign is valid.
  let portText = value.slice(separator + 1);
  if (portText.startsWith("+")) portText = portText.slice(1);
  if (!/^[0-9]+$/.test(portText)) return null;
  const port = Number(portText);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return null;
  let host = rawHost;
  if (host.startsWith("[")) {
    if (!host.endsWith("]")) return null;
    host = host.slice(1, -1);
  }
  if (host.length === 0 || /[^A-Za-z0-9.\-:_]/.test(host)) return null;
  return { host, port };
}
