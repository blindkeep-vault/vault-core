// Makes wasm_wrap.json: an X-Wing wrap made by vault-wasm, which the
// `wasm_wrap_opens_in_rust` test in src/xwing.rs opens with vault-core.
//
//   (cd vault-wasm && wasm-pack build --target web)
//   node vault-core/src/testdata/xwing/wasm_wrap.mjs vault-wasm/pkg \
//     vault-core/src/testdata/xwing/wasm_wrap.json
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [pkgDir, outPath] = process.argv.slice(2);
const w = await import(resolve(pkgDir, "vault_wasm.js"));
w.initSync({ module: readFileSync(join(pkgDir, "vault_wasm_bg.wasm")) });

const hex = (b) => Buffer.from(b).toString("hex");
const masterKey = new Uint8Array(32).fill(0x01);
const itemKey = new Uint8Array(32).fill(0x42);
const ctx = ["grant", "6f1c2d3e-0000-4000-8000-000000000001"];

const pk = w.xwing_public_key(masterKey);
const wrap = w.wrap_key_xwing(itemKey, pk, ...ctx);
const get = (o, k) => (o instanceof Map ? o.get(k) : o[k]);
const kemCt = Uint8Array.from(get(wrap, "kem_ciphertext"));
const wrapped = Uint8Array.from(get(wrap, "wrapped_key"));

// Sanity check in wasm before writing the fixture.
const back = w.unwrap_key_xwing(masterKey, kemCt, wrapped, ...ctx);
if (hex(back) !== hex(itemKey)) throw new Error("wasm round trip failed");

writeFileSync(outPath, JSON.stringify({
  master_key: hex(masterKey),
  item_key: hex(itemKey),
  context_kind: ctx[0],
  context_id: ctx[1],
  public_key: hex(pk),
  kem_ciphertext: hex(kemCt),
  wrapped_key: hex(wrapped),
}, null, 2) + "\n");
