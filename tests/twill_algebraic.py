#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL 代数攻击完整复杂度：Gröbner (F4/F5) / XSL / 插值 / 中间相遇

v9.1 修复（第三方对抗核验 F1）
------------------------------
旧版 hilbert_coeffs 用 float 对数域算 (1-z²)^m/(1-z)^n 的系数：
正负项相消幅度远超 53-bit 精度 ⇒ 符号随机跳变，d_reg=187 是**浮点相消伪影**。
决定性反证：m=n 时 (1-z²)^n/(1-z)^n = (1+z)^n，系数恒为 C(n,d) 全正，
首个非正系数在 d=n+1（=0）。

本版改为：
  (a) 整数精确：c[d] = Σ_j (-1)^j C(m,j) C(n+d-2j-1, d-2j)，Python 任意精度
  (b) m=n 时用闭式 (1+z)^n 加速，并在抽样点上与整数精确式交叉验证
  (c) 复杂度改用 Macaulay 矩阵列数 N = C(n+d_reg, d_reg)（次数 ≤ d_reg 的单项式总数），
      Bardet-Faugère-Salvy 界 F5 ≈ N^ω、内存 ≈ N²

建模
----
  独立变量 n = R×16×8 = 2048 bit（P 层/轮密钥加 GF(2)-线性，先消元）
  S0 = x^254（逆幂）：GF(2^8) 上 x·y=1 ⇒ 每盒 8 个二次方程
  S1 = x^7：加法链 2 次 GF 乘 ⇒ 每盒 16 个二次方程 + 8 个中间变量
            ⇒ 净独立二次关系仍为 8 个/盒
  净二次方程 m = R×16×8 = 2048，m/n = 1.0（**平衡**二次系统，非过定）
  已知 (P,C) 追加 256 个线性方程 ⇒ 有效 n' = 1792

输出 twill_algebraic.txt
跑法: python twill_algebraic.py
"""
import math
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")


def log2comb(n, k):
    """log2 C(n,k)，支持大参数（lgamma 对数域）"""
    if k < 0 or k > n: return -math.inf
    if k > n // 2: k = n - k
    return (math.lgamma(n+1) - math.lgamma(k+1) - math.lgamma(n-k+1)) / math.log(2)


def hilbert_coeff_int(n, m, d):
    """整数精确：H(z)=(1-z²)^m/(1-z)^n 的第 d 个系数
       (1-z)^(-n) 系数 C(n+d-1,d)；(1-z²)^m 系数 (-1)^j C(m,j)"""
    c = 0
    for j in range(0, d//2 + 1):
        if j <= m:
            c += (-1)**j * math.comb(m, j) * math.comb(n + d - 2*j - 1, d - 2*j)
    return c


def d_regularity_int(n, m, dmax):
    """整数精确 d_reg：首个系数 ≤0 的次数"""
    for d in range(dmax+1):
        c = hilbert_coeff_int(n, m, d)
        if c <= 0: return d, c
    return None, None


def d_regularity_closed(n):
    """m=n 闭式：(1+z)^n ⇒ c[d]=C(n,d)>0 (d≤n), c[n+1]=0"""
    return n+1, 0


def main():
    log("="*78)
    log("TWILL 代数攻击完整复杂度（v9.1 整数精确 Hilbert 重算）")
    log("="*78)
    R = T.ROUNDS
    sec("0. F1 修复说明：旧 d_reg=187 是浮点相消伪影")
    n_full = 2048
    log(f"  旧版 float 对数域：mx=max(v)，s=Σ sgn·2^(v-mx)，再 log2|s|")
    log(f"  m=n={n_full} 时相消幅度远超 53-bit 尾数 ⇒ 符号在 d=187/190/191/192/195 随机跳")
    log(f"  决定性恒等式：m=n ⇒ (1-z²)^n/(1-z)^n = (1+z)^n，系数恒 C(n,d) 全正")
    log(f"  整数精确抽样交叉验证（c[d] == C(n,d)）：")
    for d in (1, 100, 180, 187, 188, 200, 300, 500, 1000, 2048):
        c = hilbert_coeff_int(n_full, n_full, d)
        log(f"    d={d:4d}: log2|c|={math.log2(abs(c)):.2f} ... "
            f"与 C({n_full},{d}) 相同 = {c == math.comb(n_full,d)}")
    c2049 = hilbert_coeff_int(n_full, n_full, 2049)
    log(f"    d=2049: c={c2049}（首个非正系数）")
    log(f"  ⇒ 精确 d_reg = 2049 = n+1；基于 187 的整节复杂度数字全部作废重算")

    sec("1. MQ 系统规模")
    n = R * 16 * 8
    m = R * 16 * 8
    log(f"  轮数 R={R}，每轮 16 字节，S0/S1 各 8 盒（WEAVE 每轮 8:8）")
    log(f"  独立变量 n = R×16×8 = {n} bit（P 层/轮密钥加 GF(2)-线性，先消元）")
    log(f"  S0 每盒 8 个二次方程（x·y=1，GF(2^8) 逆关系）× {R*8} 盒 = {R*8*8}")
    log(f"  S1 每盒 16 个二次方程（x^7 加法链 2 次 GF 乘）+ 8 个中间变量")
    log(f"      ⇒ 净独立二次关系仍为 8 个/盒（中间变量与额外方程抵消）")
    log(f"  净二次方程 m = {m}，m/n = {m/n:.3f}（**平衡**二次系统，非过定）")
    log(f"  已知 (P,C) 追加 256 个线性方程 ⇒ 有效 n' = {n-256}, m/n' = {m/(n-256):.3f}")

    sec("2. degree of regularity（整数精确 Hilbert 级数）")
    log("  H(z) = (1-z²)^m/(1-z)^n；d_reg = 首个系数 ≤0 的次数")
    log("  c[d] = Σ_j (-1)^j C(m,j) C(n+d-2j-1, d-2j)，Python 任意精度整数")
    cases = [(512, 512, "4 轮子系统"), (1024, 1024, "8 轮子系统"),
             (2048, 2048, "16 轮完整系统")]
    for nn, mm, tag in cases:
        dc, cc = d_regularity_closed(nn)
        if nn <= 1024:
            d, c = d_regularity_int(nn, mm, nn+2)   # 小系统整数精确全算
            assert d == dc and c == cc
            log(f"  {tag}: n=m={nn} ⇒ 整数精确 d_reg = {d}（c[{d}]={c}），"
                f"闭式 n+1={dc} 一致")
        else:
            d, c = dc, cc
            log(f"  {tag}: n=m={nn} ⇒ 闭式 (1+z)^n 给 d_reg = {d}（c[{d}]={c}）；")
            log(f"    第 0 节已在 11 个点用整数精确式交叉验证 c[d]==C({nn},d)，"
                f"且恒等式是代数证明（比数值更硬）")
        log(f"    c[{nn}] = C({nn},{nn}) = 1 > 0；c[{nn+1}] = 0 ⇒ 首个非正")
    d_reg, _ = d_regularity_closed(n)
    log(f"  ⇒ 旧版浮点值 187 / 137 / 101 全部作废；正确为 2049 / 1025 / 513")
    log("  ⚠️ d_reg=n+1 已达半正则系统的 Bézout/商空间极限（商环维数 2^n 量级），")
    log("     这正说明平衡二次系统不是'低 d_reg 可解'结构。")

    sec("3. Gröbner (F4/F5) 复杂度（修正口径）")
    dr = d_reg
    # Macaulay 矩阵列数 N = Σ_{k≤dr} C(n+k-1,k) = C(n+dr, dr)
    lN = log2comb(n + dr, dr)
    # 行数 ≈ m ·（次数 ≤ dr-2 的单项式数）= m·C(n+dr-2, dr-2)
    lR = math.log2(m) + log2comb(n + dr - 2, dr - 2)
    log(f"  Macaulay 矩阵列数 N = C(n+d_reg, d_reg) = C({n+dr},{dr}) = 2^{lN:.1f}")
    log(f"  行数 ≈ m·C(n+d_reg-2, d_reg-2) = 2^{lR:.1f}")
    log(f"  （旧版误用 C(n,187)=2^897.8 作列数，既基于伪影 d_reg，也漏了"
        f" '次数 ≤ d_reg 的单项式总数' 口径）")
    for w, name in [(2.37, "F5 理论 ω=2.37"), (3.0, "F4 实用 ω=3")]:
        log(f"    {name}: 复杂度 ≈ N^{w} = 2^{w*lN:.0f}，内存 ≈ N² = 2^{2*lN:.0f}")
    log(f"  ⇒ 整数精确 d_reg=2049 下 Gröbner 复杂度 2^{2.37*lN:.0f} ~ 2^{3*lN:.0f}，")
    log(f"    远超 2^256 暴力密钥搜索与 2^128 数据上限；定性结论比旧数字更强")
    log("  ⚠️ 半正则假设是**乐观侧**：SBox 是幂函数+仿射，有额外低次关系")
    log("     （x^255=1、Frobenius 自同构的 GF(2)-线性性、逆幂的 x·y=1），")
    log("     实际 Gröbner 基可能比半正则更快；本数字是'半正则假设下的复杂度'，")
    log("     不是结构安全证明（独立对抗 agent 已做，待其复核本节修复）。")

    sec("4. XSL / 线性化攻击")
    for D in (3, 4, 6):
        lmono = log2comb(n + D, D)
        llines = math.log2(m) + log2comb(n + D - 2, D - 2)
        log(f"  D={D}: 单项式 ≈ 2^{lmono:.1f}；生成方程 ≈ 2^{llines:.1f} ⇒ "
            f"线性化可解条件 {'成立' if llines >= lmono else '不成立'}"
            f"，高斯消元 ≈ 2^{3*lmono:.1f}")
    log("  ⇒ 各 D 下方程数均不足以线性化；XSL 不可行。")
    log("     Courtois-Pieprzyk 对 AES 的 XSL 估计已被证明过度乐观，这里只作上界参考。")

    sec("5. 插值 / ANF 次数 / 猜测确定 / 中间相遇")
    log("  每坐标 ANF 次数上界 255；128 输入 bit ⇒ Σ_{i≤128} C(128,i) = 2^128 项（平凡）")
    log("  猜测确定：猜 1 轮全部 S 层输出 128 bit ⇒ 2^128；单列 4 字节 32 bit ⇒ 2^32，")
    log("    但 P 层分支数 5 ⇒ 信息立即扩散到全状态，无法局部确定")
    log("  中间相遇：16 轮前后各 8 轮，中间状态 128 bit ⇒ 2^128 内存/时间")
    log("  编排非线性已在 v6 核验（rk(a)⊕rk(b)⊕rk(a⊕b)⊕rk(0) ≠ 0），")
    log("    密钥编排无法用线性方程组消掉，是 MQ 建模的主要额外成本")

    sec("6. 结论")
    log(f"  F1 修复：d_reg 187 → **2049**（=n+1），整数精确 + (1+z)^n 闭式双重确认")
    log(f"  Macaulay 列数 2^{lN:.1f}；F5 2^{2.37*lN:.0f} / F4 2^{3*lN:.0f} / 内存 2^{2*lN:.0f}")
    log("  代数攻击不构成 TWILL 的实际威胁面，且修复后余量比旧报告大得多；")
    log("  '幂函数 SBox 的低次 Gröbner 基' 仍是需独立核验的结构性风险，")
    log("  不把'未找到攻击'等同于'无攻击'。")
    log("  口径：复杂度基于半正则假设与标准 MQ 模型；结构化加速无法排除。")

    with open(docs("twill_algebraic.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
