import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { loadBrand, type Brand } from "../brand.js";
import { isValidProfile } from "../protocol/names.js";
import type { Identity, PendingIdentity, StoredTunnel } from "./types.js";

interface TunnelFile {
  id: string;
  hostname: string;
  certificateExpiry: string;
}

interface PendingFile {
  id: string;
  hostname: string;
  csr: string;
}

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2) + "\n";
}

async function readOptional(path: string): Promise<string | null> {
  try {
    return await fs.readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

async function writeSecret(path: string, content: string): Promise<void> {
  await fs.writeFile(path, content, { mode: 0o600 });
  await fs.chmod(path, 0o600);
}

/** XDG data storage; profile directories 0700, secret files 0600. */
export class Storage {
  readonly root: string;

  constructor(root: string) {
    this.root = root;
  }

  static at(root: string): Storage {
    return new Storage(root);
  }

  static default(brand: Brand = loadBrand()): Storage {
    const data = process.env.XDG_DATA_HOME ?? join(homedir(), ".local", "share");
    const dir = process.env[`${brand.envPrefix}_STORAGE_DIR`] ?? brand.storageDir;
    return new Storage(join(data, dir));
  }

  private profileDir(profile: string): string {
    if (!isValidProfile(profile)) {
      throw new Error(`invalid profile name '${profile}': use lowercase letters, numbers, and hyphens`);
    }
    return join(this.root, profile);
  }

  async profiles(): Promise<string[]> {
    try {
      const entries = await fs.readdir(this.root, { withFileTypes: true });
      return entries.filter((entry) => entry.isDirectory() && isValidProfile(entry.name)).map((entry) => entry.name).sort();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  }

  async list(): Promise<StoredTunnel[]> {
    const entries: StoredTunnel[] = [];
    for (const profile of await this.profiles()) {
      const tunnel = await this.load(profile);
      if (tunnel !== null) entries.push({ profile, tunnel });
    }
    return entries;
  }

  async load(profile: string): Promise<Identity | null> {
    const dir = this.profileDir(profile);
    const tunnelText = await readOptional(join(dir, "tunnel.json"));
    if (tunnelText === null) return null;
    const tunnel = JSON.parse(tunnelText) as TunnelFile;
    const [token, privateKey, certificate, chain] = await Promise.all([
      readOptional(join(dir, "token")),
      readOptional(join(dir, "private-key.pem")),
      readOptional(join(dir, "certificate.pem")),
      readOptional(join(dir, "chain.pem")),
    ]);
    if (token === null || privateKey === null || certificate === null || chain === null) {
      throw new Error(`incomplete tunnel identity for '${profile}'`);
    }
    return {
      id: tunnel.id,
      hostname: tunnel.hostname,
      token: token.trim(),
      privateKey,
      certificate,
      chain,
      certificateExpiry: tunnel.certificateExpiry,
    };
  }

  async loadPending(profile: string): Promise<PendingIdentity | null> {
    const dir = this.profileDir(profile);
    const pendingText = await readOptional(join(dir, "pending.json"));
    if (pendingText === null) return null;
    const pending = JSON.parse(pendingText) as PendingFile;
    const [token, privateKey] = await Promise.all([
      readOptional(join(dir, "token")),
      readOptional(join(dir, "private-key.pem")),
    ]);
    if (token === null || privateKey === null) {
      throw new Error(`incomplete pending tunnel identity for '${profile}'`);
    }
    return { id: pending.id, hostname: pending.hostname, token: token.trim(), privateKey, csr: pending.csr };
  }

  async savePending(profile: string, pending: PendingIdentity): Promise<void> {
    const dir = await this.ensureDir(profile);
    await writeSecret(join(dir, "token"), pending.token + "\n");
    await writeSecret(join(dir, "private-key.pem"), pending.privateKey);
    await writeSecret(join(dir, "pending.json"), pretty({ id: pending.id, hostname: pending.hostname, csr: pending.csr }));
  }

  async save(profile: string, identity: Identity): Promise<void> {
    const dir = await this.ensureDir(profile);
    await writeSecret(join(dir, "token"), identity.token + "\n");
    await writeSecret(join(dir, "private-key.pem"), identity.privateKey);
    await writeSecret(join(dir, "certificate.pem"), identity.certificate);
    await writeSecret(join(dir, "chain.pem"), identity.chain);
    await writeSecret(join(dir, "tunnel.json"), pretty({
      id: identity.id,
      hostname: identity.hostname,
      certificateExpiry: identity.certificateExpiry,
    }));
    await fs.rm(join(dir, "pending.json"), { force: true });
  }

  async remove(profile: string): Promise<void> {
    await fs.rm(this.profileDir(profile), { recursive: true, force: true });
  }

  private async ensureDir(profile: string): Promise<string> {
    const dir = this.profileDir(profile);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    await fs.chmod(dir, 0o700);
    return dir;
  }
}

export function dataDir(): string {
  return Storage.default().root;
}

