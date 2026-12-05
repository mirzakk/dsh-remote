// AES-GCM 256 + PBKDF2-SHA256 (310k) in the same format as the page's config.json.
import { randomBytes, webcrypto } from "node:crypto";
const subtle = webcrypto.subtle;
const ITER = 310000;
export const b64 = (buf) => Buffer.from(buf).toString("base64");
export const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));

async function deriveKey(pw, salt, iter) {
  const base = await subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function decryptCfg(cfg, pw) {
  const k = await deriveKey(pw, unb64(cfg.salt), cfg.iter || ITER);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64(cfg.iv) }, k, unb64(cfg.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}

export async function encryptObj(obj, pw) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const k = await deriveKey(pw, salt, ITER);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, k, new TextEncoder().encode(JSON.stringify(obj)));
  return { enc: "AES-GCM-256", kdf: "PBKDF2-SHA256", iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct), updated: new Date().toISOString() };
}

