#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T14 幂函数型 S 盒的 Gröbner 基尝试（sympy, GF(2)）

步骤：
  1. 取 v0.13 动态盒（optimal：affine ∘ inv）的 256 点图；
  2. 求 deg≤2 隐式方程（GF(2) 零空间，39 条）并转成 sympy 多项式；
  3. 加域方程 x_i^2+x_i, y_i^2+y_i，调用 sympy.groebner（lex, modulus=2）。
如超时则如实报告“未闭”，并保留低次方程维数等可复现数据。
"""
import sys, os, signal, itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import numpy as np
import sympy as sp
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))
sbox = list(DC["S"][1][0])

def nullspace_gf2(rows, ncols):
    piv = {}
    for v in rows:
        while v:
            h = v.bit_length() - 1
            if h in piv: v ^= piv[h]
            else:
                piv[h] = v
                break
    free = [c for c in range(ncols) if c not in piv]
    out = []
    for f in free:
        vec = 1 << f
        for h, row in piv.items():
            if (row >> f) & 1:
                vec |= 1 << h
        out.append(vec)
    return out

monoms = [()]
for d in (1, 2):
    monoms += list(itertools.combinations(range(16), d))
rows = []
for x in range(256):
    y = sbox[x]
    bits = [(x >> i) & 1 for i in range(8)] + [(y >> i) & 1 for i in range(8)]
    v = 0
    for k, m in enumerate(monoms):
        if all(bits[i] for i in m): v |= 1 << k
    rows.append(v)
ns = nullspace_gf2(rows, len(monoms))
log(f"deg<=2 隐式方程（GF(2) 零空间）= {len(ns)} 条")

# sympy 变量
xs = sp.symbols('x0:8'); ys = sp.symbols('y0:8')
alls = list(xs) + list(ys)
polys = []
for v in ns:
    terms = []
    for k, m in enumerate(monoms):
        if (v >> k) & 1:
            p = 1
            for i in m: p *= alls[i]
            terms.append(p)
    polys.append(sp.Poly(sum(terms), *alls, domain=sp.GF(2)))
log(f"构造 {len(polys)} 条二元多项式")

# 截断尝试：先只用 x 侧（消元 y）不可行；这里直接 groebner，加超时
def handler(signum, frame): raise TimeoutError()
signal.signal(signal.SIGALRM, handler); signal.alarm(1800)
try:
    G = sp.groebner([p.as_expr() for p in polys], *xs, *ys, order='grevlex', modulus=2, method='f5b')
    signal.alarm(0)
    log(f"gröbner 完成: 基大小 = {len(G.exprs)}; 首项数 = {len(G)}")
    log("  （仅报告规模；完整解法/求解未做）")
except TimeoutError:
    signal.alarm(0)
    log("gröbner: 超时（1800s） ⇒ 未闭；低次方程维数数据可复现（见上）")
except Exception as e:
    signal.alarm(0)
    log(f"gröbner: 失败 {type(e).__name__}: {e}")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t14_groebner.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
