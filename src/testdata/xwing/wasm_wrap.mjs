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

// A collection grant: the collection key as the main key, and one item's
// key and file key as sub-keys, under one encapsulation.
const groupId = "7a2b3c4d-0000-4000-8000-000000000002";
const itemId = "8b3c4d5e-0000-4000-8000-000000000003";
const groupKey = new Uint8Array(32).fill(0x51);
const subs = [
  { label: "item", item_id: itemId, key: Array.from(new Uint8Array(32).fill(0x52)) },
  { label: "item-file", item_id: itemId, key: Array.from(new Uint8Array(32).fill(0x53)) },
];
const g = w.wrap_grant_xwing(groupKey, pk, groupId, subs);
const gCt = Uint8Array.from(get(g, "kem_ciphertext"));
const gWk = Uint8Array.from(get(g, "wrapped_key"));
const gSubs = get(g, "sub_keys").map((k) => Uint8Array.from(k));
const opened = w.unwrap_grant_xwing(masterKey, gCt, gWk, groupId,
  subs.map((s, i) => ({ ...s, key: Array.from(gSubs[i]) })));
if (hex(get(opened, "main_key")) !== hex(groupKey)) throw new Error("wasm grant round trip failed");
get(opened, "sub_keys").forEach((k, i) => {
  if (hex(k) !== hex(subs[i].key)) throw new Error(`wasm sub-key ${i} round trip failed`);
});

writeFileSync(outPath, JSON.stringify({
  master_key: hex(masterKey),
  item_key: hex(itemKey),
  context_kind: ctx[0],
  context_id: ctx[1],
  public_key: hex(pk),
  kem_ciphertext: hex(kemCt),
  wrapped_key: hex(wrapped),
  grant: {
    target_id: groupId,
    main_key: hex(groupKey),
    kem_ciphertext: hex(gCt),
    wrapped_key: hex(gWk),
    sub_keys: subs.map((s, i) => ({
      label: s.label,
      item_id: s.item_id,
      key: hex(s.key),
      wrapped: hex(gSubs[i]),
    })),
  },
}, null, 2) + "\n");
