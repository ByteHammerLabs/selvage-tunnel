export const RETRY_BASE_MS = 250;
export const RETRY_MAX_MS = 8_000;
export const RETRIES = 6;
export const RETRY_MAX_SHIFT = 16;

export type Repeat = "idempotent" | "once";

export function retryableStatus(status: number, repeat: Repeat): boolean {
  if (repeat === "idempotent") return status === 429 || (status >= 500 && status <= 599);
  switch (status) {
    case 429:
    case 503:
    case 521:
    case 522:
    case 523:
    case 525:
      return true;
    default:
      return false;
  }
}

/** `[min, max]` delay in milliseconds for `attempt` (0-based). */
export function retryDelayMs(attempt: number, retryAfter?: string): [number, number] {
  if (retryAfter !== undefined && retryAfter.trim() !== "") {
    const text = retryAfter.trim();
    if (/^[0-9]+$/.test(text)) {
      const seconds = Number(text);
      const delay = Math.min(seconds * 1000, RETRY_MAX_MS);
      return [delay, delay];
    }
  }
  const shift = Math.min(Math.max(attempt, 0), RETRY_MAX_SHIFT);
  const delay = Math.min(RETRY_BASE_MS * 2 ** shift, RETRY_MAX_MS);
  return [Math.floor(delay / 2), delay];
}

export function cloudflareReason(status: number): string | undefined {
  switch (status) {
    case 520: return "the server returned an unknown error";
    case 521: return "the server refused the connection";
    case 522: return "the connection to the server timed out";
    case 523: return "the server is unreachable";
    case 524: return "the server did not answer in time";
    case 525: return "the SSL handshake with the server failed";
    case 526: return "the server's certificate is invalid";
    case 527: return "the connection to the server failed";
    default: return undefined;
  }
}

export function statusMessage(status: number, body: string): string {
  const reason = cloudflareReason(status);
  if (reason !== undefined) return `Cloudflare ${status}: ${reason}`;
  const trimmed = body.trim();
  if (trimmed === "") return `HTTP ${status}`;
  return Array.from(trimmed).slice(0, 200).join("");
}
