# ePrint 投稿信息草稿（v0.13.0.0 preprint）

## Title

TWILL: A 128-bit Block Cipher with Key-Dependent Round S-boxes and Dynamic Linear Layers

## Authors

Laevatain (Independent researcher, TWILL project)
GitHub: https://github.com/Leiwanting — Gitee: https://gitee.com/laevataina

## Abstract (plain text, 可粘贴)

We describe TWILL, a 128-bit block cipher with a 256-bit key and 16 rounds, constructed as a byte-oriented substitution-permutation network over GF(2^8) (polynomial 0x11D). Every round uses two key-dependent 8-bit S-boxes derived from the round keys via HMAC-SHA256 and SHA-256. Each dynamic S-box is affine-equivalent to the inversion map, and therefore all of them reach the optimal 8-bit differential and linear bounds DDT_max = 4, LAT_max = 16. The linear layer combines a 16x16 Cauchy MDS matrix of branch number 17 (the maximum for a 16-byte state) with a per-round key-dependent byte permutation chosen from the 576 Latin squares of order 4 and a key-dependent post-permutation. The key schedule is non-linear (S-box based, STIR=6) and folds the full 256-bit schedule state into each 128-bit round key. An AEAD mode combines a synthetic IV tag (HMAC-SHA256, 128 bits) with counter-mode encryption. A MILP search certifies a 16-round single-trail bound of 2^-816 for both differential and linear trails (136 active S-boxes, gap 0). We give the full specification, test vectors, a constant-time-oriented Python reference implementation with bitsliced and masked back-ends, and we discuss limitations: the trail bounds are necessary conditions rather than proofs, no third-party cryptanalysis has been performed, and the design is experimental. TWILL is an open research/educational project developed with AI assistance.

## Keywords

block cipher; substitution-permutation network; wide trail; MDS code; key-dependent S-box; dynamic permutation; AEAD; SIV

## Topics

Secret-key cryptography (primary); block ciphers

## Comments

8 pages. Reference implementation, test vectors and changelog:
https://github.com/Leiwanting/TWILL (mirror: https://gitee.com/laevataina/TWILL)

## License

Not fixed. At submission the author chooses explicitly from:
CC BY, CC BY-SA, CC BY-NC, CC BY-NC-SA, CC BY-NC-ND, CC0.
(Since 2022; before that the default was CC BY, hence the rumour.)
Authors keep their copyright; IACR only gets a non-exclusive, irrevocable
distribution license.

Suggested: CC BY (most common, widest reuse) or CC0 (no restrictions).
Note: once chosen, the license cannot be changed.

## Files

- PDF: TWILL_v0.13.0.0_preprint.pdf
- Source: TWILL_v0.13.0.0_preprint.tex (pdflatex, article 11pt)
