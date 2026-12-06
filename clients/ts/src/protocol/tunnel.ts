import { z } from "zod";

export const tunnelStateSchema = z.enum(["offline", "online"]);
export type TunnelState = z.infer<typeof tunnelStateSchema>;

export const tunnelInfoSchema = z
  .object({
    id: z.string(),
    hostname: z.string(),
    state: tunnelStateSchema,
    certificateId: z.string().optional(),
    certificateID: z.string().optional(),
  })
  .transform(({ certificateId, certificateID, ...rest }) => ({
    ...rest,
    certificateId: certificateID ?? certificateId,
  }));
export type TunnelInfo = z.infer<typeof tunnelInfoSchema>;

export const createTunnelRequestSchema = z.object({
  name: z.string().optional(),
});

export const createTunnelResponseSchema = z.object({
  tunnel: tunnelInfoSchema,
  token: z.string(),
});
export type CreateTunnelResponse = z.infer<typeof createTunnelResponseSchema>;

export const bindCertificateRequestSchema = z.object({
  csr: z.string(),
});
