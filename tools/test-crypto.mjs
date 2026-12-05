// Self-check: round trip, wrong password rejected, output has the page's field set.
import assert from "node:assert/strict";
import { encryptObj, decryptCfg } from "./crypto.mjs";
const obj = { url: "https://example-test.trycloudflare.com", services: { delete: "x" } };
const enc = await encryptObj(obj, "pw-test-1");
assert.deepEqual(Object.keys(enc).sort(), ["ct", "enc", "iter", "iv", "kdf", "salt", "updated"]);
assert.deepEqual(await decryptCfg(enc, "pw-test-1"), obj);
await assert.rejects(decryptCfg(enc, "wrong"));
console.log("crypto self-check OK");
