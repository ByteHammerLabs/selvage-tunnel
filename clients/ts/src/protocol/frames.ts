export const CONN_ID_SIZE = 4;
export const MAX_PAYLOAD_SIZE = 32 * 1024;
export const MAX_FRAME = CONN_ID_SIZE + MAX_PAYLOAD_SIZE;

export interface ParsedDataFrame {
  conn: number;
  payload: Uint8Array;
}

/** Big-endian u32 connID followed by the payload. */
export function encodeDataFrame(conn: number, payload: Uint8Array): Uint8Array {
  if (!Number.isInteger(conn) || conn < 0 || conn > 0xffffffff) {
    throw new RangeError(`connID out of range: ${conn}`);
  }
  const frame = new Uint8Array(CONN_ID_SIZE + payload.length);
  new DataView(frame.buffer, frame.byteOffset, frame.byteLength).setUint32(0, conn, false);
  frame.set(payload, CONN_ID_SIZE);
  return frame;
}

export function decodeDataFrame(frame: Uint8Array): ParsedDataFrame {
  if (frame.length < CONN_ID_SIZE) {
    throw new RangeError(`frame is ${frame.length} bytes, need at least ${CONN_ID_SIZE}`);
  }
  const conn = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(0, false);
  return { conn, payload: frame.slice(CONN_ID_SIZE) };
}
