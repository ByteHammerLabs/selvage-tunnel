import { CONN_ID_SIZE, MAX_PAYLOAD_SIZE, decodeDataFrame, encodeDataFrame, type ParsedDataFrame } from "./frames.js";

/** WebSocket subprotocol negotiated for the bridge. */
import { loadBrand } from "../brand.js";

export const WEBSOCKET_SUBPROTOCOL = loadBrand().protocol.bridgeSubprotocol;

/** Error codes carried by `attach_error` and `reset`, mirroring the v1 protocol. */
export const BridgeErrorCode = {
  BAD_ATTACH: "bad_attach",
  BAD_TOKEN: "bad_token",
  TUNNEL_NOT_BOUND: "tunnel_not_bound",
  CERT_NOT_READY: "cert_not_ready",
  REPLACED: "replaced",
  UPSTREAM_CONNECT_FAILED: "upstream_connect_failed",
  UPSTREAM_IO_ERROR: "upstream_io_error",
  CLIENT_IO_ERROR: "client_io_error",
  IDLE_TIMEOUT: "idle_timeout",
  ROUTE_CONFLICT: "route_conflict",
  INVALID_ROUTE: "invalid_route",
  UNKNOWN_ROUTE: "unknown_route",
  TOO_MANY_CONNECTIONS: "too_many_connections",
} as const;

export type BridgeErrorCodeValue = (typeof BridgeErrorCode)[keyof typeof BridgeErrorCode];

/** Default timing values from the v1 bridge specification. */
export const BridgeTiming = {
  HEARTBEAT_MS: 15_000,
  IDLE_TIMEOUT_MS: 45_000,
  CONNECT_TIMEOUT_MS: 10_000,
  RECONNECT_BACKOFF_MIN_MS: 250,
  RECONNECT_BACKOFF_MAX_MS: 30_000,
} as const;

/** Binary frame layout: big-endian u32 conn ID followed by payload. */
export const DataFrame = {
  CONN_ID_SIZE,
  MAX_PAYLOAD_SIZE,
} as const;

/** Parse a binary frame, returning null for a frame shorter than the conn ID. */
export function parseDataFrame(data: Uint8Array): ParsedDataFrame | null {
  try {
    return decodeDataFrame(data);
  } catch {
    return null;
  }
}

/** Build a binary frame; the 32 KiB chunking is the tunnel's responsibility. */
export function buildDataFrame(conn: number, payload: Uint8Array): Uint8Array {
  return encodeDataFrame(conn, payload);
}
