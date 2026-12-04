# X-Wing test vectors

`test-vectors.json` holds the test vectors for draft-connolly-cfrg-xwing-kem-06,
from <https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/main/spec/test-vectors.json>.
This copy comes from the `x-wing` 0.1.1 crate (`tests/test-vectors.json`), which
tests itself against the same file.

Each vector gives:
- `seed`: the decapsulation key
- `pk`: the public key `KeyGen(seed)` must produce
- `eseed`: the 64 bytes of encapsulation randomness
- `ct` and `ss`: the ciphertext and shared secret that encapsulation must produce

`src/xwing.rs` checks all three vectors through the same calls the wrap uses:
`DecapsulationKey::from(seed)` and `encapsulate_deterministic(eseed)`.

# Cross-check with vault-wasm

`wasm_wrap.json` is a wrap made by vault-wasm, running in Node, for master key
`[0x01; 32]`. The `wasm_wrap_opens_in_rust` test checks that vault-core derives
the same public key and opens the wrap. `wasm_wrap.mjs` makes the fixture, and
also checks that the wrap opens in wasm before writing it:

```bash
(cd vault-wasm && wasm-pack build --target web)
node vault-core/src/testdata/xwing/wasm_wrap.mjs vault-wasm/pkg \
  vault-core/src/testdata/xwing/wasm_wrap.json
```
