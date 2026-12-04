import { isValidRoute, parseTarget } from "./names.js";

export type ProxyProtocol = "v1" | "v2";

export interface Route {
  target: string;
  proxyProtocol?: ProxyProtocol;
}

function proxyProtocol(value: unknown): ProxyProtocol {
  if (value === "v1" || value === "v2") return value;
  throw new Error(`unknown proxy protocol ${String(value)}`);
}

/** Parse a profile/API route: a target string or an object with target/options. */
export function parseRoute(value: unknown): Route {
  if (typeof value === "string") {
    if (parseTarget(value) === null) throw new Error(`invalid target '${value}'`);
    return { target: value };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("route must be a string or an object");
  }
  const object = value as Record<string, unknown>;
  for (const key of Object.keys(object)) {
    if (key !== "target" && key !== "proxy_protocol" && key !== "proxyProtocol") {
      throw new Error(`unknown route key '${key}'`);
    }
  }
  const target = object.target;
  if (typeof target !== "string") throw new Error("route has no target");
  if (parseTarget(target) === null) throw new Error(`invalid target '${target}'`);
  const version = object.proxy_protocol ?? object.proxyProtocol;
  if (version === undefined) return { target };
  return { target, proxyProtocol: proxyProtocol(version) };
}

export function routeToJSON(route: Route): string | { target: string; proxy_protocol: string } {
  if (route.proxyProtocol === undefined) return route.target;
  return { target: route.target, proxy_protocol: route.proxyProtocol };
}

export function routeToSDK(route: Route): string | { target: string; proxyProtocol: string } {
  if (route.proxyProtocol === undefined) return route.target;
  return { target: route.target, proxyProtocol: route.proxyProtocol };
}

export function validateRoute(name: string, route: Route): void {
  if (!isValidRoute(name)) throw new Error(`invalid route name '${name}'`);
  if (parseTarget(route.target) === null) {
    throw new Error(`invalid target '${route.target}' for route '${name}': use host:port`);
  }
}
