import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
  BridgeErrorCode,
  BridgeTiming,
  DataFrame,
  MAX_FRAME,
  WEBSOCKET_SUBPROTOCOL,
  buildDataFrame,
  decodeDataFrame,
  parseDataFrame,
} from "../src/index.js";

const upstream = JSON.parse(readFileSync(new URL("../../../internal/testconfig/upstream.json", import.meta.url), "utf8"));

describe("bridge protocol", () => {
  test("exposes the v1 constants", () => {
    expect(WEBSOCKET_SUBPROTOCOL).toBe(upstream.protocol.bridge_subprotocol);
    expect(BridgeTiming).toMatchObject({
      HEARTBEAT_MS: 15_000,
      IDLE_TIMEOUT_MS: 45_000,
      CONNECT_TIMEOUT_MS: 10_000,
      RECONNECT_BACKOFF_MIN_MS: 250,
      RECONNECT_BACKOFF_MAX_MS: 30_000,
    });
    expect(BridgeErrorCode.ROUTE_CONFLICT).toBe("route_conflict");
    expect(DataFrame).toEqual({ CONN_ID_SIZE: 4, MAX_PAYLOAD_SIZE: 32 * 1024 });
  });

  test("round-trips a big-endian u32 frame", () => {
    const payload = new Uint8Array([1, 2, 3, 4]);
    const frame = buildDataFrame(0x01020304, payload);
    expect([...frame.slice(0, 4)]).toEqual([1, 2, 3, 4]);
    expect(parseDataFrame(frame)).toEqual({ conn: 0x01020304, payload });
  });

  test("rejects short frames", () => {
    expect(parseDataFrame(new Uint8Array([1, 2, 3]))).toBeNull();
  });

  test("protocol frame codec does not impose the tunnel's 32 KiB chunk cap", () => {
    // Upstream encode/decode_data_frame only handle the conn ID; the tunnel
    // chunks at MAX_PAYLOAD_SIZE, not the frame codec.
    const payload = new Uint8Array(32 * 1024 + 1);
    const encoded = buildDataFrame(1, payload);
    expect(encoded.length).toBe(MAX_FRAME + 1);
    const frame = new Uint8Array(MAX_FRAME + 1);
    expect(decodeDataFrame(frame).payload.length).toBe(MAX_FRAME + 1 - 4);
  });
});
