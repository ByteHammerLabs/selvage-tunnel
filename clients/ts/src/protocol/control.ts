import { z } from "zod";

const uint32 = z.number().int().min(0).max(0xffffffff);
const uint64 = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const clientInfo = z.object({ version: z.string(), max_conns: uint32 });

const attach = z.object({
  type: z.literal("attach"),
  token: z.string(),
  transport: z.literal("ws"),
  routes: z.array(z.string()),
  client: clientInfo,
});
const pingPong = (type: "ping" | "pong") => z.object({ type: z.literal(type), time_sent: uint64 });
const end = z.object({ type: z.literal("end"), conn: uint32 });
const reset = z.object({ type: z.literal("reset"), conn: uint32, code: z.string() });

export const clientMessageSchema = z.discriminatedUnion("type", [
  attach,
  pingPong("ping"),
  pingPong("pong"),
  end,
  reset,
]);
export type ClientMessage = z.infer<typeof clientMessageSchema>;

const attached = z.object({
  type: z.literal("attached"),
  session: z.string(),
  routes: z.array(z.string()),
  heartbeat_ms: uint64,
  idle_timeout_ms: uint64,
});
const attachError = z.object({ type: z.literal("attach_error"), code: z.string() });
const open = z.object({
  type: z.literal("open"),
  conn: uint32,
  peer: z.string(),
  sni: z.string(),
  alpn: z.string(),
});
const drain = z.object({ type: z.literal("drain"), reason: z.string() });

export const serverMessageSchema = z.discriminatedUnion("type", [
  attached,
  attachError,
  open,
  pingPong("ping"),
  pingPong("pong"),
  drain,
  end,
  reset,
]);
export type ServerMessage = z.infer<typeof serverMessageSchema>;

export const serverTypes = new Set<ServerMessage["type"]>([
  "attached",
  "attach_error",
  "open",
  "ping",
  "pong",
  "drain",
  "end",
  "reset",
]);

export function decodeClientMessage(value: unknown): ClientMessage {
  return clientMessageSchema.parse(value);
}

export function encodeClientMessage(value: ClientMessage): string {
  return JSON.stringify(clientMessageSchema.parse(value));
}

/** Unknown, well-formed server types return null; malformed known types throw. */
export function decodeServerMessage(value: unknown): ServerMessage | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("server message must be an object");
  }
  const type = (value as { type?: unknown }).type;
  if (typeof type !== "string") throw new Error("server message has no string type");
  if (!serverTypes.has(type as ServerMessage["type"])) return null;
  return serverMessageSchema.parse(value);
}

export function decodeServerText(text: string): ServerMessage | null {
  return decodeServerMessage(JSON.parse(text));
}
