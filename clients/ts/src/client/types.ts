import type { Route } from "../protocol/routes.js";

export interface Identity {
  id: string;
  hostname: string;
  token: string;
  privateKey: string;
  certificate: string;
  chain: string;
  /** ISO-8601 expiry, as the API and `tunnel.json` carry it. */
  certificateExpiry: string;
}

export interface PendingIdentity {
  id: string;
  hostname: string;
  token: string;
  privateKey: string;
  csr: string;
}

/** A route value: `host:port` or a target with options. */
export type RouteValue = string | Route;
export type Routes = Readonly<Record<string, RouteValue>>;

export interface StoredTunnel {
  profile: string;
  tunnel: Identity;
}

export type ProvisionStage =
  | "checking-certificate"
  | "creating-tunnel"
  | "generating-key"
  | "generating-csr"
  | "resuming-certificate"
  | "requesting-certificate"
  | "waiting-certificate"
  | "saving-identity"
  | "ready";

export interface ProgressOptions {
  onProgress?: (stage: ProvisionStage) => void;
}

export type RuntimeState =
  | "waiting-routes"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "stopped";

export interface TunnelStatus {
  state: RuntimeState;
  hostname: string;
  routes: Routes;
  session?: string | undefined;
  connections: number;
  lastError?: string | undefined;
  /** Unix milliseconds of the last successful attach. */
  connectedAt?: number | undefined;
}

export type ClientEvent =
  | { type: "connecting"; attempt: number }
  | { type: "connected"; session: string; routes: ReadonlyArray<string> }
  | { type: "disconnected"; reason: string }
  | { type: "reconnecting"; attempt: number; delayMs: number }
  | { type: "route-conflict"; routes: ReadonlyArray<string> }
  | { type: "connection-opened"; conn: number; route: string; peer: string; sni: string }
  | { type: "connection-closed"; conn: number; route: string; error?: string }
  | { type: "certificate-renewed"; expiry: string }
  | { type: "stopped"; error?: string };

export interface ConnectOptions {
  /** Aborts provisioning or closes an established tunnel. */
  signal?: AbortSignal;
  /** `retry` (default) retries a held route; `fail` stops the tunnel. */
  onRouteConflict?: "retry" | "fail";
  /** Receives every event, including those before `connect` resolves. */
  onEvent?: (event: ClientEvent) => void;
  /** Receives certificate provisioning stages. */
  onProgress?: (stage: ProvisionStage) => void;
}
