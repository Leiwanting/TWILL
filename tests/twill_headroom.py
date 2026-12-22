#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""
TWILL 数值余量清单：还有哪些数值能提高、代价多大、值不值得动

只做测量与建议，不改默认结构 / 不改 KAT。
v8 起：Python 等价优化与 C 端 O3 已合入默认实现，A/B 节改为测量"当前默认 vs naive/-O2 对照"。
输出 TWILL数值余量清单.md
跑法: python twill_headroom.py
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import os
import random
import subprocess
import time
import twill as T
import twill_session as S

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")
RNG = random.Random(20261218)


# ---------------------------------------------------------------- A
def python_speedup():
    sec("A. Python 参考实现性能（v8 等价优化已合入默认实现）")
    # naive 逐字节 / GF 点积参考（v5~v7 口径），用于量化 v8 已落地的收益
    def sub_naive(x, r=1):
        b = T.int_to_bytes(x)
        return T.bytes_to_int([T.S1[v] if T.assign(i, r) else T.S0[v]
                               for i, v in enumerate(b)])
    def perm_naive(x, inv=False):
        b = T.int_to_bytes(x)
        if not inv:
            s = [[b[T.PBOX_INV[4*c+r]] for c in range(4)] for r in range(4)]
            m = [[T.gf8_dot(T.MDS[i], [s[j][c] for j in range(4)])
                  for c in range(4)] for i in range(4)]
            return T.bytes_to_int([m[r][c] for c in range(4) for r in range(4)])
        s = [[b[4*c+r] for c in range(4)] for r in range(4)]
        s = [[T.gf8_dot(T.MDS_INV[i], [s[j][c] for j in range(4)])
              for c in range(4)] for i in range(4)]
        t = [0]*16
        for c in range(4):
            for r in range(4): t[T.PBOX_INV[4*c+r]] = s[r][c]
        return T.bytes_to_int(t)
    def enc_naive(pt, rk, R):
        st = (pt & T.MASK_B) ^ rk[0]
        for r in range(1, R + 1):
            st = sub_naive(st, r)
            if r < R: st = perm_naive(st)
            st ^= rk[r]
        return st

    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    rk = T.key_schedule(K)
    xs = [RNG.getrandbits(128) for _ in range(64)]
    ok_s = all(sub_naive(v, r) == T.sub_bytes(v, r=r)
               for r in range(1, T.ROUNDS + 1) for v in xs[:8])
    ok_p = all(perm_naive(v) == T.permute(v) and perm_naive(v, True) == T.permute_inv(v)
               for v in xs)
    ok_e = all(enc_naive(v, rk, T.ROUNDS) == T.encrypt_block(v, K, rk=rk) for v in xs)
    log(f"  等价性：S 层 {'OK' if ok_s else 'FAIL'} / P 层 {'OK' if ok_p else 'FAIL'} / "
        f"整体加密 {'OK' if ok_e else 'FAIL'}（bytes.translate+轮掩码 vs 预计算乘表）")

    M = 4096                                   # 64 KiB
    t = time.time()
    for i in range(M): enc_naive(i, rk, T.ROUNDS)
    slow = time.time() - t
    t = time.time()
    for i in range(M): T.encrypt_block(i, K, rk=rk)
    fast = time.time() - t
    kb_s, kb_f = 64 / slow, 64 / fast
    log(f"  裸分组：naive 逐字节参考 {kb_s:.0f} KiB/s → v8 默认 {kb_f:.0f} KiB/s"
        f"（{kb_f/kb_s:.1f}×，{M} 块）")
    data = bytes(RNG.getrandbits(8) for _ in range(64 * 1024))
    t = time.time(); T.ctr_apply(K, b"0"*12, data); dt = time.time() - t
    log(f"  CTR 64 KiB：{64/dt:.0f} KiB/s（v8 默认实现）")
    return kb_f / kb_s, kb_f


# ---------------------------------------------------------------- B
def c_speedup():
    sec("B. C 端编译余量（v8 默认 O3 已落地）")
    if not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)),"twill.c")): log("  跳过"); return None
    def measure(exe):
        vs = []
        for _ in range(3):
            r = subprocess.run([exe], text=True, capture_output=True, timeout=300)
            for l in r.stdout.splitlines():
                if "MiB/s" in l: vs.append(float(l.split("=")[1].split("MiB/s")[0].strip()))
            if "总计 0 项失败" not in r.stdout: return None
        return sorted(vs)[len(vs)//2]
    cur = measure("./twill")
    log(f"  当前 make 默认(-O3 -march=native -funroll-loops): {cur:.1f} MiB/s"
        f"（3 次测量中位数，单次波动较大）")
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-o", "_twill_o2", "twill.c"],
                   capture_output=True, timeout=120)
    v2 = measure("./_twill_o2")
    log(f"  -O2 对照: {v2:.1f} MiB/s ⇒ 默认 O3 相对 O2 {(cur/v2-1)*100:+.1f}%")
    os.remove("_twill_o2")
    log("  ⇒ 纯编译选项收益有限；再上一档需 SBox T-table / SIMD（GF(2^8) 乘用 pshufb），")
    log("    与'恒时/bitsliced'是同一条工程线，收益未量化")
    return cur


# ---------------------------------------------------------------- C
def protocol_numbers():
    sec("C. 协议/会话数值余量")
    log(f"  nonce: 96 bit；尾 4 字节编码 = {S.EPOCH_BITS} bit epoch + {S.SEQ_BITS} bit seq")
    log(f"  EPOCH_LIMIT = {S.EPOCH_LIMIT} (=2^{S.EPOCH_BITS}，已用满编码位宽，不可再升)")
    log(f"  MAX_PER_EPOCH = 2^{S.SEQ_BITS} = {S.MAX_PER_EPOCH}，"
        f"已用满 24-bit seq 编码位宽，不可再升")
    log(f"  CTR counter 2^32 块 = 64 GiB/nonce；tag {T.TAG_LEN*8} bit；"
        f"HKDF 上限 255×32 B")
    log(f"  ROUNDS = {T.ROUNDS}，分组/密钥 = {T.BLOCK_BITS}/{T.KEY_BITS} bit")
    log("  ⇒ tag 128 bit、nonce 96 bit、分组 128 bit 均为标准口径，不建议改")
    log("    分组升到 256 bit 会与'4×4 字节状态 + 字节 PBox'整体分叉，属重新设计而非调数值")


# ---------------------------------------------------------------- D
def structure_numbers():
    sec("D. 结构类数值余量（详见 twill_milp.txt，此处汇总）")
    log("  已枚举完的结构余量（结论见 twill_milp.txt 第 4~6 节）：")
    log("   · 织纹 WEAVE：12870 个 2/2 平衡图案中 2 轮最优代价分布 {20:1974, 22:9276, 24:1620}，")
    log("     当前 WEAVE 已在最高档 24 ⇒ **无余量**")
    log("   · MDS 掩码门数：v8 已换 30000 次采样最优的 505（v5~v7 为 568，−63 / 11.1%），AES 同口径 400")
    log("   · S1 幂指数：128 个置换幂中，等价类外最优谱为 (LAT,DDT)=(16,16)（如 e=31，次数 5）；")
    log("     换 e=31 得线性 2^-600 / 差分 2^-454，最弱口径 454 与当前 (e=7) 的 454 **持平**，")
    log("     只是把弱点从线性侧搬到差分侧 ⇒ 不建议换")
    log("  不可提高的数值（理论顶）：")
    log("   · 8-bit SBox 的 DDT=4 / LAT=16 / 次数 7（S0 已到顶）")
    log("   · 4×4 MDS 分支数 5（已到顶）")
    log("   · 系数汉明重量 ≤2 已是非循环 MDS 的低重量档")
    log("   · 字节 PBox 单 16-循环、列完备、不保持行/列分块（对称性已最低）")
    log("   · SBox 两表相同项 0/256、不动点 0/0")


# ---------------------------------------------------------------- E
def recommendation(a, c):
    sec("E. 结论：按性价比排序（v9 状态）")
    log(f"  已落地·零风险：Python 等价优化 {a[0]:.1f}×（当前 {a[1]:.0f} KiB/s）、"
        f"C 默认 O3（{c:.1f} MiB/s）、测试样本数全线上调、C padding 向量 22 组")
    log("  已落地·需重固化 KAT：MDS 505 门（−63 / 11.1%）、MAX_PER_EPOCH 2^24，"
        "KAT/头文件由 twill_gen_headers.py 全量重固化")
    log("  已量化不改默认：T-table 实测 −20.8~−23.8%（1.06 MiB 表缓存代价），"
        "pshufb GF 乘约 459 M 乘组/s（需整轮 SIMD 化才体现收益）")
    log("  剩余零风险：测试样本数继续堆量（卡方检出力随 √N 增长）")
    log("  v9/v9.1 已闭环：R=15 曲线、代数复杂度(整数精确 d_reg=2049)、组合区分器(BCT/boomerang)、"
        "bitsliced 恒时+cache-timing、持久化深化、T-table/SIMD 量化、完整特征簇可精确口径")
    log("  分析缺口：16 轮全空间特征簇带符号和（MILP/#SAT）、幂函数 SBox 低次 Gröbner 基、"
        "功耗/电磁/DFA/掩码、多机共享状态工程化、第三方对抗核验（用户已安排）")
    log("  不建议动：再加轮 / 升分组 / 升 SBox 位宽 / 改 tag 与 nonce 长度 / 换织纹 / 换 S1 幂")
    log("")
    log("  本脚本只测量与建议，未修改任何默认参数、表、矩阵、轮数或 KAT。")


if __name__ == "__main__":
    log("# TWILL 数值余量清单")
    log("")
    log("> 只做测量与建议，不改默认结构 / 不改 KAT。数值来自本目录代码实测。")
    a = python_speedup()
    c = c_speedup()
    protocol_numbers()
    structure_numbers()
    recommendation(a, c)
    with open(docs("TWILL数值余量清单_重算.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
