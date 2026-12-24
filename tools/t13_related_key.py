#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T13 相关密钥 — 系统化统计（经验）+ 相关密钥活动模式的 MILP 下界

1) 经验：1000 个单 bit 主密钥差分 Δ，统计 Δrk[r] 的活跃字节数（r=0..16）。
2) MILP（scipy milp）：在“相关密钥 trail 活动模式”下，把 Δrk 的活动字节当自由
   变量（最乐观假设：攻击者可任意选择轮密钥差分），求 16 轮最小活跃 S 盒。
   这是相关密钥 setting 的**必要条件下界**（不是存在性证明）。
"""
import sys, os, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np
from scipy.optimize import milp, LinearConstraint, Bounds
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

RNG = random.Random(20261224)
K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF

def wt(x):
    return sum(1 for i in range(16) if (x >> (8 * i)) & 0xFF)

log("=" * 92); log("TWILL v0.13.0.0 · T13 相关密钥分析"); log("=" * 92)

log("### 1. 经验统计：1000 个单 bit 主密钥差分")
mins = [16] * 17; sums = [0] * 17
for _ in range(1000):
    b = RNG.randrange(256)
    D = 1 << b
    rk0 = T.key_schedule(K0); rk1 = T.key_schedule(K0 ^ D)
    for r in range(17):
        w = wt(rk0[r] ^ rk1[r]); mins[r] = min(mins[r], w); sums[r] += w
log(f"  Δrk[r] 活跃字节 均值 (r=0..16): {[round(s/1000,1) for s in sums]}")
log(f"  Δrk[r] 活跃字节 min  (r=0..16): {mins}")
log(f"  全部 17 个轮密钥差分均非零：{all(m>0 for m in mins)}")

log("### 2. 相关密钥活动模式 MILP（最乐观：Δrk 自由可选的必要条件下界）")
# 变量：x[r][i] 轮 r 进入 S 的活跃（r=1..R），a[r] 列活跃（MDS 16x16: 用整体 w 界）
R = 16; n = 16 * R
c = np.zeros(n)
for r in range(R):
    for i in range(16): c[r * 16 + i] = 1.0
rows = []; lb = []; ub = []
for r in range(1, R):          # w_r + w_{r+1} >= 17（非零行）
    row = np.zeros(n)
    row[(r - 1) * 16:r * 16] = 1; row[r * 16:(r + 1) * 16] = 1
    rows.append(row); lb.append(17); ub.append(np.inf)
# 每个轮次各自有 Δrk[r] 注入（相关密钥）⇒ w_r 可任意，不设更多约束
A = np.array(rows); cons = LinearConstraint(A, lb, ub)
integ = np.ones(n)
res = milp(c=c, constraints=cons, integrality=integ, bounds=Bounds(0, 1), options={"time_limit": 120})
log(f"  最乐观相关密钥活动模式最小活跃盒（R=16）= {res.fun}")
log("  （含义：即便攻击者能随意选每轮密钥差分，分支数仍迫使 ≥ res.fun 个活跃盒）")

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t13_related_key.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
