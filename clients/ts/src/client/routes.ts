import { LABEL_PATTERN, ROOT_ROUTE, isValidRoute, publicHostname } from "../protocol/names.js";
import type { Routes } from "./types.js";

/** The route name for the tunnel hostname itself. */
export { ROOT_ROUTE, LABEL_PATTERN };

/** Whether `name` is a valid route name: `@` or one lowercase DNS label. */
export const isValidRouteName = (name: string): boolean => isValidRoute(name);

/** The public URL of a route on a tunnel hostname. */
export function publicUrl(route: string, hostname: string): string {
  return `https://${publicHostname(route, hostname)}`;
}

/** The public URL of each route on a tunnel hostname. */
export function publicUrls(routes: Routes, hostname: string): Readonly<Record<string, string>> {
  return Object.fromEntries(Object.keys(routes).map((route) => [route, publicUrl(route, hostname)]));
}
