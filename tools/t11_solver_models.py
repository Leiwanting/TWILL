#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T11 求解器模型：截断差分 / 不可能差分（活动模式级）

模型：字节活跃数 w_r（第 r 轮 S 层输入）。P 层 = R_r·MDS·Q_r 为字节置换 + 16×16
Cauchy MDS（分支数 17）⇒ 非零输入时 w_r + w_{r+1} ≥ 17；零不变。
用 z3 判可达；并用 DP 复算最小总活跃盒（与 MILP 2^-816 口径对齐）。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import z3

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

R = 16
log("=" * 92); log("TWILL v0.13.0.0 · T11 求解器（z3）截断差分 / 不可能差分"); log("=" * 92)

def model(Rn, w_in=None, w_out=None):
    s = z3.Solver()
    w = [z3.Int(f"w{r}") for r in range(Rn)]
    for r in range(Rn):
        s.add(w[r] >= 0, w[r] <= 16)
    for r in range(Rn - 1):
        s.add(z3.Implies(w[r] == 0, w[r+1] == 0))
        s.add(z3.Implies(w[r] != 0, w[r+1] != 0))
        s.add(z3.Implies(w[r] != 0, w[r] + w[r+1] >= 17))
    if w_in is not None: s.add(w[0] == w_in)
    if w_out is not None: s.add(w[Rn-1] == w_out)
    return s

log("### 1. 1 轮不可能差分（活动级）")
for wo in (1, 15, 16):
    log(f"  w_in=1 → w_out={wo}: {'SAT' if model(2,1,wo).check()==z3.sat else 'UNSAT（不可能）'}")

log("### 2. R 轮 (w_in, w_out) 可达矩阵（活动级，枚举 0..16）")
for Rn in (2, 3, 4, 6):
    imp = []
    for wi in range(1, 17):
        for wo in range(1, 17):
            if model(Rn, wi, wo).check() == z3.unsat: imp.append((wi, wo))
    log(f"  R={Rn}: 不可达对 = {len(imp)} 个；样例 {imp[:8]}{' …' if len(imp)>8 else ''}")

log("### 3. 最小总活跃盒（DP，从 w1=1 起，16 轮）")
INF = 10**9
def min_total(Rn, w1=1):
    from functools import lru_cache
    @lru_cache(None)
    def f(r, w):
        if r == Rn: return w
        best = INF
        for nxt in range(1, 17):
            if w + nxt >= 17:
                best = min(best, f(r+1, nxt))
        return w + best if best < INF else INF
    return f(1, w1)
for Rn in (2, 4, 8, 12, 16):
    log(f"  R={Rn}: 最小总活跃盒 = {min_total(Rn)}")

log("### 4. 结论")
log("  活动模式级：只有平凡不可能差分（1 轮 1→<16）；2 轮起 (1→1) 可达。")
log("  更细的不可能差分需 DDT-0 约束（值级），当前模型未包含。")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t11_solver_models.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
