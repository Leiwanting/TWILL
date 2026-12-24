#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T12 值级不可能差分（精确枚举，reduced-round）

思路（固定密钥 K0 的动态盒）：
  δ1 = e0·a（单字节 0x01）→ 轮 1 的 S 输出只有第 0 字节可动（b ∈ DDT 支撑）
  → P_1 后重量 = 16（分支数 17 的分支约束，1+16=17）
  R=2：轮 2 只 S 无 P ⇒ 输出重量 16 ⇒ 1→1 不可能（严格）
  R=3：设 δ3 = P_2(dout2) = e_j ⇒ dout2 = P_2^{-1}(e_j) 被唯一确定；
       检查 ∀i: dout2[i] ∈ DDT 支撑(δ2[i]) 是否成立。
枚举 a=1 的全部 b 与 16 个 j：任一成立 ⇒ 1→1 可达（SAT），否则不可能。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
RK = T.key_schedule(K0); DC = T.dyn_ctx(tuple(RK))

def support(sbox, a):
    S = list(sbox)
    return sorted({S[x] ^ S[x ^ a] for x in range(256)})

def weights(x):
    return sum(1 for i in range(16) if (x >> (8 * i)) & 0xFF)

log("=" * 92); log("TWILL v0.13.0.0 · T12 值级不可能差分（精确枚举）"); log("=" * 92)

a = 1
b_set = support(DC["S"][1][T.assign(0, 1)], a)
log(f"  δ1 = e0·{a:02x}；轮1 S 输出候选 b 数 = {len(b_set)}")

# R=2：严格重量论证
d2 = T.permute(a << 120, r=1, dc=DC)
log(f"  R=2: wt(P1(δ'1)) = {weights(d2)}（恒 16）⇒ 轮2 仅 S ⇒ 输出重量 16 ⇒ 1→1 不可能")

# R=3：枚举
found = []
for b in b_set:
    d1 = b << 120
    state2 = T.permute(d1, r=1, dc=DC)
    bb = [(state2 >> (8 * (15 - i))) & 0xFF for i in range(16)]
    if any(bi == 0 for bi in bb):   # 分支数保证不会发生
        continue
    for j in range(16):
        target = 1 << (8 * (15 - j))
        dout2 = T.permute(target, inv=True, r=2, dc=DC)
        bo = [(dout2 >> (8 * (15 - i))) & 0xFF for i in range(16)]
        ok = True
        for i in range(16):
            if bo[i] == 0:
                ok = False; break
            t = T.assign(i, 2)
            if bo[i] not in support(DC["S"][2][t], bb[i]):
                ok = False; break
        if ok:
            found.append((b, j))
log(f"  R=3: 1→1 可达性枚举：成立 {len(found)} 个 (b, j) / 共 {len(b_set)*16} 次检查")
if found[:3]: log(f"    示例 {found[:3]}")
log(f"  ⇒ R=3 值级 1→1 {'不是' if found else '是'}不可能差分")
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t12_value_id.txt"), "w", encoding="utf-8").write("\n".join(OUT) + "\n")
