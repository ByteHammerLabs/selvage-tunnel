import { Buffer } from "node:buffer";
import { Pkcs10CertificateRequestGenerator, SubjectAlternativeNameExtension } from "@peculiar/x509";

export interface KeyAndCSR {
  privateKey: string;
  csr: string;
}

function pem(label: string, bytes: ArrayBuffer): string {
  const lines = Buffer.from(bytes).toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** A PKCS#10 CSR for `hostname` and `*.hostname`, signed with `keys`. */
export async function certificateRequest(hostname: string, keys: CryptoKeyPair): Promise<string> {
  const csr = await Pkcs10CertificateRequestGenerator.create(
    {
      name: `CN=${hostname}`,
      signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
      keys,
      extensions: [
        new SubjectAlternativeNameExtension([
          { type: "dns", value: hostname },
          { type: "dns", value: `*.${hostname}` },
        ]),
      ],
    },
    crypto,
  );
  return csr.toString("pem");
}

/** Generate a P-256 key and a PKCS#10 CSR for the tunnel hostname + wildcard. */
export async function generateKeyAndCSR(hostname: string): Promise<KeyAndCSR> {
  const keys = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const csr = await certificateRequest(hostname, keys);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
  return { privateKey: pem("PRIVATE KEY", pkcs8), csr };
}
