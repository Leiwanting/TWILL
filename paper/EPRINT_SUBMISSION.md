# ePrint 投稿信息草稿（v0.13.0.0 preprint）

## Title

TWILL: A Wide-Trail SPN with Key-Dependent Round Functions

## Authors

Laevatain (Independent researcher, TWILL project)
GitHub: https://github.com/Leiwanting — Gitee: https://gitee.com/laevataina

## Abstract (plain text, 可粘贴)

We describe TWILL, a 128-bit block cipher with a 256-bit key and 16 rounds whose round functions are key-dependent: two S-boxes per round and a per-round byte permutation are derived from the round keys via HMAC-SHA256 and SHA-256, while every S-box stays affine-equivalent to the inversion map (DDT_max = 4, LAT_max = 16) and the linear layer (16x16 Cauchy MDS, branch number 17, plus a permutation from the 576 Latin squares of order 4 and a post-permutation) reaches the maximum branch number for a 16-byte state. We report a systematic security evaluation: a MILP single-trail bound of 2^-816 for both differential and linear trails (136 active S-boxes, gap 0), branch number 17, integral properties, boomerang uniformity 6, algebraic degree 7, 39 quadratic implicit equations and a 184-element Groebner basis for the S-box graph, and exact impossible-differential results for reduced rounds. We give the full specification, KAT vectors, and four reference implementations (Python, Java, Rust, C) that agree on all tests, with constant-time and ISW-masked paths. The 16-round characteristic-cluster signed sum remains open.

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
