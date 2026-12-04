import { z } from "zod";

export const certificateStateSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("challenge"), token: z.string(), key: z.string() }),
  z.object({ type: z.literal("issuing") }),
  z.object({ type: z.literal("ready"), certificate: z.string(), chain: z.string(), expiry: z.string() }),
  z.object({ type: z.literal("failed"), reason: z.string() }),
]);
export type CertificateState = z.infer<typeof certificateStateSchema>;

export const certificateInfoSchema = z.object({
  id: z.string(),
  state: certificateStateSchema,
});
export type CertificateInfo = z.infer<typeof certificateInfoSchema>;
