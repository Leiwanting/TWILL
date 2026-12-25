# TWILL ports (Java / Rust)

Reference ports of TWILL v0.13.0.0, byte-for-byte compatible with the Python reference
(KAT vectors match `docs/twill_kat.txt`).

| file | language | deps | build / run |
|---|---|---|---|
| `java/TWILL.java` | Java 17+ | none (JDK: MessageDigest, Mac) | `javac TWILL.java && java TWILL kat` |
| `rust/main.rs` | Rust 1.75+ | std only (own SHA-256 / HMAC) | `rustc -O main.rs -o twill_rs && ./twill_rs kat` |
| `c/twill.c` | C99, Linux x86_64 (or native) | libc only | `cc -O2 twill.c -o twill && ./twill kat`（x86_64: `x86_64-linux-gnu-gcc -O2 -static twill.c -o twill_x86_64`，qemu-x86_64 验证）|

All ports implement: key schedule (STIR=6, fold), dynamic S-boxes
(HMAC-SHA256 -> SHA-256 -> affine(inv)), dynamic P-box (576 Latin squares) +
post-permutation, 16x16 Cauchy MDS, SIV+CTR AEAD.  Decryption is included
(`DEC OK` printed).

Also ported (same as Python default):
- **constant-time path** (default): S layer = full-table scan + mask selection
  (`ctLookup` / `ct_lookup`), P layer / key schedule use branchless GF(2^8)
  multiplication and constant-time `sub_word32`;
- **ISW masked path**: `encryptBlockMasked(pt, key, d, rng)` / 
  `encrypt_block_masked(.., d, seed, ..)` — d-th order Boolean masking with
  ANF evaluation of the dynamic S-boxes; `MASKED1 OK` / `MASKED2 OK` for d=1,2.
  Default RNG is a CSPRNG: Java `java.security.SecureRandom`, Rust
  `/dev/urandom` (`Rng::os()`), C `/dev/urandom`.  For reproducible tests a
  deterministic xorshift / `java.util.Random` can be passed explicitly (not
  CSPRNG).

C port cross-compile for Linux x86_64 (tested under qemu-x86_64):

```
x86_64-linux-gnu-gcc -O2 -static c/twill.c -o twill_x86_64
qemu-x86_64 ./twill_x86_64
```

KAT output (same for both):

```
KAT 16C3D940AB8804779C9BAD77AEB1EAB8
KAT CCD74C8A13B1907279550A98EC48631C
KAT AAFC9E1309472F3065F69E8DC205A0CD
KAT 335BF14EBD9963BD1B0BA566D6AF98D9
DEC OK
CTR 878D4B919D5C9C8DD9383E06A676F1B4020975D8D5952E41EC1F01E868015DE6
SEAL 765E568473A63C174EAD249AFA3329D5A60E35EA13CDE48BB694C7208395BD7E5299B8BCE7BF023674FDA1C3235BEF5F
OPEN 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
```

Notes: these are *reference* ports (straight-line table implementation, not
constant-time; the Python default path is the constant-time one).
