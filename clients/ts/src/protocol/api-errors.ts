import { z } from "zod";

/** API error body: `_tag` is preserved verbatim; unknown tags stay strings. */
export const apiErrorSchema = z.object({
  _tag: z.string(),
  // Rust's `ApiError` has `#[serde(default)]` on message; Go matches it.
  message: z.string().default(""),
});
export type APIErrorBody = z.infer<typeof apiErrorSchema>;

/** Known API error tags from `packages/protocol/src/api/errors.ts`. */
export const API_ERROR_TAGS = [
  "InvalidRequestError",
  "UnauthorizedError",
  "TunnelNotFoundError",
  "CertificateNotFoundError",
  "InvalidHostnameError",
  "HostnameUnavailableError",
  "CertificateInProgressError",
  "ServiceUnavailableError",
] as const;

export type APIErrorTag = (typeof API_ERROR_TAGS)[number];

export function isAPIErrorTag(value: string): value is APIErrorTag {
  return (API_ERROR_TAGS as readonly string[]).includes(value);
}
