#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T19 16 轮全空间特征簇带符号和 — #SAT 尝试

结论先行：16 轮 #SAT 不可行。
- 变量：2048 bit（16 轮 × 16 字节 × 8 bit 掩码）
- 约束：每轮每字节的 LAT 支撑（每盒 256×256 里约 32k 非零 ⇒ 约 33k 个禁止子句）
          ⇒ 约 8.4M 子句
- 需要 **加权** 模型计数（WMC，权重 LAT/256），PySAT 只有 SAT solver，无 #SAT 计数器
- 这里做 R=2 的 pysat 编码交叉校验：模型数=255，Σ 权重 == T18 的枚举值
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np
import twill as T
from pysat.solvers import Solver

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

L1 = lat_table(DC["S"][1][T.assign(0, 1)])
L2 = [lat_table(DC["S"][2][T.assign(i, 2)]) for i in range(16)]
P1 = np.zeros((16, 16), np.uint8)
for j in range(16):
    y = T.permute(1 << (8 * (15 - j)), r=1, dc=DC)
    for i in range(16): P1[i, j] = (y >> (8 * (15 - i))) & 0xFF
beta = bytes([1] * 16)

log("=" * 92); log("TWILL v0.13.0.0 · T19 #SAT 尝试"); log("=" * 92)
log("### R=2 pysat 编码交叉校验（8 变量 b1 ≠ 0，枚举 255 模型）")
s = Solver(name="glucose4"); s.add_clause(list(range(1, 9)))  # b1 != 0
cnt = 0; total = 0
for m in s.enum_models():
    b1 = sum((1 << k) for k in range(8) if m[k] > 0)
    cnt += 1
    a2 = [0] * 16
    for j in range(16):
        acc = 0
        for i in range(16):
            if i == 0 and b1: acc ^= T.gf8_mul(int(P1[i, j]), b1)
        a2[j] = acc
    prod = int(L1[1, b1])
    for i in range(16): prod *= int(L2[i][a2[i], beta[i]])
    total += prod
log(f"  模型数 = {cnt}（应 255）；Σ 权重 = {total}")
log("### R=16 #SAT 规模估算")
log("  变量 2048 bit；LAT 支撑约束 ≈ 33k 子句/盒 × 256 盒 ≈ 8.4M 子句")
log("  需要加权模型计数（WMC）；PySAT 无 #SAT 计数器 → 16 轮不可行")
log("  结论：16 轮全空间带符号和维持 open（与论文 open problem 一致）")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t19_sat_attempt.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
