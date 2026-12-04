import "reflect-metadata";
import { describe, expect, test } from "vitest";
import { Pkcs10CertificateRequest, SubjectAlternativeNameExtension } from "@peculiar/x509";
import { certificateRequest } from "../src/index.js";

const keys = () =>
  crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  ) as Promise<CryptoKeyPair>;

describe("certificate request", () => {
  for (const hostname of ["lwoyjcaeyxv6.selvage-tunnel.example", `${"a".repeat(60)}.${"b".repeat(60)}.selvage-tunnel.example`]) {
    test(`parses and verifies for ${hostname.length}-character hostnames`, async () => {
      for (let i = 0; i < 3; i++) {
        const pair = await keys();
        const pem = await certificateRequest(hostname, pair);
        const request = new Pkcs10CertificateRequest(pem);
        expect(await request.verify(crypto)).toBe(true);
        expect(String(request.subjectName.getField("CN"))).toBe(hostname);
        const extension = request.extensions.find((candidate) => candidate.type === "2.5.29.17");
        const names = new SubjectAlternativeNameExtension(extension!.rawData).names.items
          .filter((name) => name.type === "dns")
          .map((name) => name.value);
        expect(names).toEqual([hostname, `*.${hostname}`]);
        const expected = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
        expect(new Uint8Array(request.publicKey.rawData)).toEqual(expected);
      }
    });
  }
});
