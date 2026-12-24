#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T20 Ganak (#SAT) 上阵：R=2 / R=3 线性 hull trail 计数（精确）

用 pyganak.Counter（精确 #SAT）。模型：掩码 bit 变量 + LAT 支撑禁止子句。
R=2：8 变量；R=3：8+128(b2) +128(a2)+128(a3) 辅助。
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np
import twill as T
from pyganak import Counter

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

def mat_of(fn):
    M = np.zeros((16, 16), np.uint8)
    for j in range(16):
        y = fn(1 << (8 * (15 - j)))
        for i in range(16): M[i, j] = (y >> (8 * (15 - i))) & 0xFF
    return M

# GF(2) 位矩阵：输出 bit (j,k) = XOR of 输入 bit (i,l) 按位矩阵
def gfb(M):
    rows = [set() for _ in range(128)]
    for j in range(16):
        for l in range(8):
            a = [0] * 16; a[j] = 1 << l
            # mask transpose: out[j] = Σ_i M[i][j]·a[i]  (GF(2^8) 乘)
            for jj in range(16):
                acc = 0
                for i in range(16):
                    if a[i]: acc ^= T.gf8_mul(int(M[i, jj]), a[i])
                for k in range(8):
                    if (acc >> k) & 1: rows[jj * 8 + k].add(j * 8 + l)
    return rows

P1 = mat_of(lambda v: T.permute(v, r=1, dc=DC))
P2 = mat_of(lambda v: T.permute(v, r=2, dc=DC))

class C:
    def __init__(self):
        self.c = Counter(); self.n = 0
    def nv(self, k=1):
        self.n += k; return list(range(self.n - k + 1, self.n + 1))
    def clause(self, lits): self.c.add_clause(lits)

def xor_into(cc, out, inputs):
    """out = XOR(inputs)  (Tseitin 链)"""
    if len(inputs) == 0:
        cc.clause([-out]); return
    if len(inputs) == 1:
        cc.clause([-out, inputs[0]]); cc.clause([out, -inputs[0]]); return
    cur = inputs[0]
    for i in range(1, len(inputs)):
        nxt = inputs[i]
        if i < len(inputs) - 1:
            y = cc.nv(1)[0]
            # y = cur xor nxt
            cc.clause([-y, cur, nxt]); cc.clause([-y, -cur, -nxt])
            cc.clause([y, -cur, nxt]); cc.clause([y, cur, -nxt])
            cur = y
        else:
            cc.clause([-out, cur, nxt]); cc.clause([-out, -cur, -nxt])
            cc.clause([out, -cur, nxt]); cc.clause([out, cur, -nxt])

log("=" * 92); log("TWILL v0.13.0.0 · T20 Ganak #SAT（线性 hull trail 计数）"); log("=" * 92)

L1 = lat_table(DC["S"][1][T.assign(0, 1)])
L2 = [lat_table(DC["S"][2][T.assign(i, 2)]) for i in range(16)]

# --------- R=2 ---------
cc = C(); b1 = cc.nv(8)
for v in range(256):
    if L1[1, v] == 0:
        cc.clause([-b1[k] if (v >> k) & 1 else b1[k] for k in range(8)])
t0 = time.time(); cnt2 = cc.c.count(); dt = time.time() - t0
log(f"R=2 #SAT: 模型数 = {cnt2}（{time.strftime('%H:%M:%S')}，{dt:.1f}s）")
log(f"  与 LAT 行支撑计数对比: {int((L1[1] != 0).sum() - 1)}（a=1 的非零 b1 数）")

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t20_ganak.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")

L3 = [lat_table(DC["S"][3][T.assign(i, 3)]) for i in range(16)]
R2 = gfb(P1); R3 = gfb(P2)
cc = C()
b1 = cc.nv(8); a2 = cc.nv(128); b2 = cc.nv(128); a3 = cc.nv(128)
for v in range(256):
    if L1[1, v] == 0:
        cc.clause([-b1[k] if (v >> k) & 1 else b1[k] for k in range(8)])
# a2 = P1^T b1
for r in range(128):
    inputs = [b1[l] for (i, l) in [(idx // 8, idx % 8) for idx in R2[r]] if i == 0]
    # 输入 bit 只可能是 pos0（其它位置 a1=0 ⇒ b1 只有 0 号字节）
    if inputs:
        xor_into(cc, a2[r], inputs)
    else:
        cc.clause([-a2[r]])
# a3 = P2^T b2
for r in range(128):
    xor_into(cc, a3[r], [b2[idx] for idx in R3[r]])
# round2 LAT 支撑
for i in range(16):
    L = L2[i]
    za, zb = np.nonzero(L == 0)
    ab = a2[i * 8:(i + 1) * 8]; bb = b2[i * 8:(i + 1) * 8]
    for a, b in zip(za.tolist(), zb.tolist()):
        cl = []
        for k in range(8):
            cl.append(-ab[k] if (a >> k) & 1 else ab[k])
            cl.append(-bb[k] if (b >> k) & 1 else bb[k])
        cc.clause(cl)
# round3 输出 β=0x01×16：LAT[a][1]!=0 才行
for i in range(16):
    L = L3[i]
    for a in range(256):
        if L[a, 1] == 0:
            cc.clause([-a3[i * 8 + k] if (a >> k) & 1 else a3[i * 8 + k] for k in range(8)])
log(f"R=3 模型: vars={cc.n}, clauses={cc.c.nof_clauses()}")
t0 = time.time()
try:
    cnt3 = cc.c.count()
    log(f"R=3 #SAT: 模型数 = {cnt3}（{time.time()-t0:.1f}s）")
except Exception as e:
    log(f"R=3 #SAT 失败: {type(e).__name__}: {e}（{time.time()-t0:.1f}s）")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t20_ganak.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
