import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const PREFIX = "v1:";

export function resolveEncryptionKey(encryptionKey: string, databasePath: string): Buffer {
  if (encryptionKey && encryptionKey.trim().length > 0) {
    return crypto.createHash("sha256").update(encryptionKey.trim(), "utf8").digest();
  }

  if (databasePath === ":memory:") {
    return crypto.randomBytes(32);
  }

  const keyFilePath = path.join(path.dirname(databasePath), ".dino.key");
  if (fs.existsSync(keyFilePath)) {
    const existing = fs.readFileSync(keyFilePath, "utf8").trim();
    if (existing.length > 0) {
      return crypto.createHash("sha256").update(existing, "utf8").digest();
    }
  }

  fs.mkdirSync(path.dirname(keyFilePath), { recursive: true });
  const generated = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(keyFilePath, `${generated}\n`, { mode: 0o600 });
  return crypto.createHash("sha256").update(generated, "utf8").digest();
}

export function encryptSecret(plaintext: string, key: Buffer): string {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${PREFIX}${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptSecret(payload: string, key: Buffer): string {
  if (!payload.startsWith(PREFIX)) {
    throw new Error("Unsupported encrypted payload format");
  }
  const parts = payload.slice(PREFIX.length).split(":");
  if (parts.length !== 3) {
    throw new Error("Malformed encrypted payload");
  }
  const [ivHex, tagHex, dataHex] = parts;
  const iv = Buffer.from(ivHex, "hex");
  const authTag = Buffer.from(tagHex, "hex");
  const encrypted = Buffer.from(dataHex, "hex");

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString("utf8");
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}
