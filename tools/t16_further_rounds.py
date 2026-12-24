#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T16 更远轮：值级不可能差分（R=4 蒙特卡洛）+ 截断差分实测分布"""
import sys, os, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))
RNG = random.Random(20261224)
IDX = np.arange(256)

def sup_table(s):
    M = np.zeros((256, 256), bool)
    s = np.frombuffer(bytes(s), dtype=np.uint8).astype(np.int32)
    for a in range(1, 256):
        d = s ^ s[IDX ^ a]
        M[a, d] = True
    return M

log("=" * 92); log("TWILL v0.13.0.0 · T16 更远轮：值级不可能差分 / 截断差分"); log("=" * 92)

# ---- 1. 截断差分（经验分布，R=2,3,4）----
def enc_red(pt, R):
    rk = T.key_schedule(K0, rounds=R); dc = T.dyn_ctx(tuple(rk))
    st = pt ^ rk[0]
    if T.INITIAL_P: st = T.permute(st, r=0, dc=dc)
    for r in range(1, R + 1):
        st = T.sub_bytes(st, r=r, dc=dc)
        if r < R: st = T.permute(st, r=r, dc=dc)
        st ^= rk[r]
    return st

for R in (2, 3, 4):
    ws = {}
    for _ in range(100):
        x = RNG.getrandbits(128); c1 = enc_red(x, R); c2 = enc_red(x ^ 1, R)
        w = sum(1 for i in range(16) if ((c1 ^ c2) >> (8 * i)) & 0xFF)
        ws[w] = ws.get(w, 0) + 1
    log(f"  R={R} 输出重量分布（100 对, δ=e0·01）: {dict(sorted(ws.items()))}")

# ---- 2. R=4 值级 1→1 蒙特卡洛 ----
S1 = {t: sup_table(DC["S"][1][t]) for t in (0, 1)}
S2 = {t: sup_table(DC["S"][2][t]) for t in (0, 1)}
S3 = {t: sup_table(DC["S"][3][t]) for t in (0, 1)}
ASS1 = [T.assign(i, 1) for i in range(16)]
ASS2 = [T.assign(i, 2) for i in range(16)]
ASS3 = [T.assign(i, 3) for i in range(16)]
cand1 = np.flatnonzero(S1[ASS1[0]][1]).tolist()

def to_bytes(x): return [(x >> (8 * (15 - i))) & 0xFF for i in range(16)]
def from_bytes(b):
    v = 0
    for x in b: v = (v << 8) | int(x)
    return v

hits = 0; trials = 2000
for _ in range(trials):
    b = RNG.choice(cand1)
    d1 = from_bytes([b] + [0] * 15)
    st2 = to_bytes(T.permute(d1, r=1, dc=DC))
    dout2 = [int(RNG.choice(np.flatnonzero(S2[ASS2[i]][st2[i]]))) for i in range(16)]
    st3 = to_bytes(T.permute(from_bytes(dout2), r=2, dc=DC))
    ok = False
    for j in range(16):
        tgt = from_bytes([0] * j + [1] + [0] * (15 - j))
        dout3 = to_bytes(T.permute(tgt, inv=True, r=3, dc=DC))
        if all(S3[ASS3[i]][st3[i]][dout3[i]] for i in range(16)):
            ok = True; break
    hits += int(ok)
log(f"  R=4 值级 1→1 蒙特卡洛：{hits}/{trials} 命中"
    f"{' ⇒ 找到 trail（不是不可能差分）' if hits else ' ⇒ 未发现（仍为 1→1 不可能？未证明）'}")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t16_further_rounds.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
