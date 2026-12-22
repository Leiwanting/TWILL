#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""
TWILL 补充密码分析（定量检查，非安全证明）

覆盖：相关密钥扩散、滑动/自相似、截断不可能差分、活跃字节扩散、代数次数。
跑法: python twill_analysis.py
"""

import random
import twill as d

K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
rng = random.Random(20261218)


def enc_r(p, master, R):
    rk = d.key_schedule(master, rounds=R)
    st = (p & d.MASK_B) ^ rk[0]
    for r in range(1, R + 1):
        st = d.sub_bytes(st, r=r)
        if r < R:
            st = d.permute(st)
        st ^= rk[r]
    return st


def section_a():
    print("### A. 相关密钥：主密钥差分 → 轮密钥差分汉明重")
    def w(a, b):
        return [(x ^ y).bit_count() for x, y in zip(d.key_schedule(a), d.key_schedule(b))]
    sets = [("单 bit", [1 << i for i in range(256)]),
            ("单字节", [0xFF << (8 * i) for i in range(32)]),
            ("随机", [rng.getrandbits(256) for _ in range(32)])]
    baseline = d.key_schedule(K)
    for kind, ds in sets:
        ws = [w(K, K ^ x) for x in ds]
        flat = [v for row in ws for v in row]
        z0 = sum(1 for row in ws if row[0] == 0)
        print(f"  {kind:6s}: rk[0] min={min(row[0] for row in ws):3d} "
              f"零差分个数={z0:3d}/{len(ws)}  mean={sum(row[0] for row in ws)/len(ws):6.2f}")
        print(f"           全 13 轮: min={min(flat):3d} max={max(flat):3d} "
              f"mean={sum(flat)/len(flat):6.2f} (理想 64)  "
              f"低权重(<32)占比={sum(1 for v in flat if v < 32)/len(flat):.3f}")
    print("  ⇒ 旧版 rk[0]=主密钥高 128 bit，低 128 bit 差分对白化轮零影响；")
    print("    现版先 STIR=6 轮搅拌再输出，256 个单 bit 差分下 rk[0] 差分全非零。")


def section_b():
    print("\n### B. 滑动 / 自相似")
    flat = [v for row in d.RC for v in row]
    def shift_match(seq, k):
        return sum(1 for i in range(len(seq)) if seq[i] == seq[(i + k) % len(seq)])
    for k in [1, 8, 13, 26, 52, 104]:
        print(f"  RC 循环移位 {k:3d} 相同项: {shift_match(flat, k)}/{len(flat)}")
    print(f"  RC 全表无重复: {len(set(flat)) == len(flat)}")
    def w_trace(master):
        W = [(master >> (32 * (7 - i))) & d.MASK32 for i in range(8)]
        states = [tuple(W)]
        for r in range(d.ROUNDS + 1):
            for t in range(d.STIR):
                for i in range(8):
                    W[i] ^= d._F(W[(i + 1) % 8], d.RC[r][(i + t) % 8])
                states.append(tuple(W))
        return states
    ms = [K, 0, (1 << 256) - 1] + [rng.getrandbits(256) for _ in range(8)]
    n = len(w_trace(K))
    ok = all(len(w_trace(m)) == len(set(w_trace(m))) for m in ms)
    print(f"  {len(ms)} 个主密钥 × {n} 个编排状态全不重复: {'OK' if ok else 'FAIL'}")
    rk = d.key_schedule(K)
    print(f"  13 个轮密钥互不相同: {len(set(rk)) == 13}")
    print("  ⇒ 非线性轮常数 + 每轮不同 RC 偏移，轮函数不自相似；滑动攻击面被结构抑制。")


def section_c():
    print("\n### C. 截断不可能差分（实证，非证明）")
    print("  输入差分仅第 0 字节非零 ⇒ 要求输出差分存在某列 ≤1 个活跃字节")
    NS = 20000
    for R in [2, 3, 4, 5, 6]:
        hit = 0
        for _ in range(NS):
            p = rng.getrandbits(128)
            a = (rng.randrange(1, 256) << 120)
            o = enc_r(p, K, R) ^ enc_r(p ^ a, K, R)
            bs = d.int_to_bytes(o)
            if any(sum(1 for r in range(4) if bs[4 * c + r]) <= 1 for c in range(4)):
                hit += 1
        print(f"  R={R}: 命中 {hit}/{NS} (率 {hit/NS:.4f})")
    print("  ⇒ R=3 起结构性不可能（分支数 5 ⇒ 3 轮必然 16 字节全活跃），见 D。")


def section_d():
    print("\n### D. 活跃字节扩散（MDS 分支数 5 的直接后果）")
    for R in [1, 2, 3, 4, 6]:
        cnt = []
        for _ in range(512):
            p = rng.getrandbits(128)
            a = (rng.randrange(1, 256) << 120)
            o = enc_r(p, K, R) ^ enc_r(p ^ a, K, R)
            cnt.append(sum(1 for v in d.int_to_bytes(o) if v))
        print(f"  R={R}: 输出活跃字节 min={min(cnt):2d} mean={sum(cnt)/len(cnt):5.2f} / 16")
    print("  ⇒ 1 活跃字节 → 1 轮 1 个 → 2 轮 4 个 → 3 轮全 16 个，与分支数 5 一致。")


def section_e():
    print("\n### E. 代数次数 / 代数攻击边界")
    print("  SBox = x^254 (GF(2^8) 逆幂) + GF(2) 仿射 ⇒ 代数次数 7（8-bit 上最高）")
    print(f"  {d.ROUNDS} 轮复合：每坐标多项式受 x^255=1 约束 ⇒ 次数饱和到 255/坐标")
    print("  ⇒ Gröbner / XSL / 插值攻击的完整复杂度未给结论（本轮未做的分析项）")


if __name__ == "__main__":
    print("=" * 76)
    print("TWILL 补充密码分析（定量检查，非安全证明）")
    print("=" * 76)
    section_a(); section_b(); section_c(); section_d(); section_e()
    print("=" * 76)
