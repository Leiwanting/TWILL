#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T18 特征簇带符号和 — R=2 全空间精确（v0.13.0.0 结构）

固定输入掩码 a1（单字节）= 0x01@pos0，固定输出掩码 β（全 16 字节 0x01）：
  Corr = Σ_{b1} LAT1[a1][b1] · Π_i LAT2_i[a2[i]][β_i],  a2 = Lᵀ b1
（b1 只有 pos0 非零：权重 1 的掩码经 MDSᵀ 后变成 16 字节全非零，故只需枚举 255 个 b1）
差分同构：Pr = Σ_{δ'} DDT1[Δin][δ'] · Π_i DDT2_i[Lδ'][Δout] / 256^{32}
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np, math
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))
PAR = np.array([bin(i).count("1") & 1 for i in range(256)], dtype=np.int8)
X = np.arange(256)

def lat_table(s):
    s = np.frombuffer(bytes(s), dtype=np.uint8).astype(np.int32)
    M = 1 - 2 * PAR[(X[:, None] & X[None, :])].astype(np.int32)
    N = 1 - 2 * PAR[(s[:, None] & X[None, :])].astype(np.int32)
    return M.T @ N

def ddt_table(s):
    s = np.frombuffer(bytes(s), dtype=np.uint8).astype(np.int32)
    D = np.zeros((256, 256), np.int32)
    for a in range(1, 256):
        d = s ^ s[X ^ a]
        np.add.at(D[a], d, 1)
    return D

def get_box(r, i): return DC["S"][r][T.assign(i, r)]

def mat_of(fn):
    M = np.zeros((16, 16), np.uint8)
    for j in range(16):
        y = fn(1 << (8 * (15 - j)))
        for i in range(16): M[i, j] = (y >> (8 * (15 - i))) & 0xFF
    return M

P1 = mat_of(lambda v: T.permute(v, r=1, dc=DC))
log("=" * 92); log("TWILL v0.13.0.0 · T18 R=2 全空间精确特征簇和"); log("=" * 92)

beta = bytes([1] * 16)
log(f"### 线性 hull: a1 = 0x01@pos0, β = {beta.hex()}")
L1 = lat_table(get_box(1, 0)); L2 = [lat_table(get_box(2, i)) for i in range(16)]
corr = 0
for b1 in range(1, 256):
    c1 = int(L1[1, b1])
    if c1 == 0: continue
    # a2 = P1^T b1：a2[j] = Σ_i P1[i][j]·b1[i] (GF(2^8))
    a2 = [0] * 16
    for j in range(16):
        acc = 0
        for i in range(16):
            if i == 0: acc ^= T.gf8_mul(int(P1[i, j]), b1)
        a2[j] = acc
    prod = c1
    for i in range(16):
        prod *= int(L2[i][a2[i], beta[i]])
    corr += prod
corr_full = corr * (256 ** 15)   # round1 其它 15 个盒 LAT[0][0]=256
log(f"  Σ(含 256^15) = {corr_full}；Corr = /256^32 ≈ 2^{math.log2(abs(corr_full)) - 256 if corr_full else 0:.2f}")

log("### 差分 hull: Δin = 0x01@pos0, Δout = 0x01 × 16")
D1 = ddt_table(get_box(1, 0)); D2 = [ddt_table(get_box(2, i)) for i in range(16)]
s = 0; nz = 0
for d1 in range(1, 256):
    c1 = int(D1[1, d1])
    if c1 == 0: continue
    # Δ2 = P1 · d1 (GF(2^8) 线性)
    d2 = [0] * 16
    for i in range(16):
        acc = 0
        for j in range(16):
            if j == 0: acc ^= T.gf8_mul(int(P1[i, j]), d1)
        d2[i] = acc
    prod = c1
    for i in range(16):
        prod *= int(D2[i][d2[i], 1])
    s += prod; nz += (prod != 0)
s_full = s * (256 ** 15)
log(f"  Σ(含 256^15) = {s_full}（非零项 {nz}）；Pr = /256^32 ≈ 2^{math.log2(s_full) - 256 if s_full else 0:.2f}")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t18_cluster_r2.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
