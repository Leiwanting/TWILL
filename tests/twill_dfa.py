#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""
TWILL v10 · 故障注入（DFA）与侧信道面评估

做三件事：
  [1] 构造可注入故障的轮函数（在指定轮、指定层后翻转单 bit / 单字节）
  [2] 实测密文差分结构，验证「末轮无 P 层 + P 层分支数 5」推导的扩散模式
  [3] 给出标准 DFA 恢复末轮轮密钥的复杂度，以及为什么它不等于恢复主密钥

输出 twill_dfa.txt
跑法: python twill_dfa.py
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import collections
import math
import time
import twill as T

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")

B2I = lambda b: int.from_bytes(b, "big")
I2B = lambda x: x.to_bytes(16, "big")


def enc_fault2(pt, rk, inject_at, pos, mask):
    """inject_at = (round, 'after_s' | 'after_p' | 'after_ark')，返回 (正常密文, 故障密文)"""
    def run(do_fault):
        st = (pt & T.MASK_B) ^ rk[0]
        fr, where = inject_at
        for r in range(1, T.ROUNDS + 1):
            st = T.sub_bytes(st, r=r)
            if do_fault and r == fr and where == "after_s":
                st ^= (mask << (8 * (15 - pos)))
            if r < T.ROUNDS:
                st = T.permute(st)
                if do_fault and r == fr and where == "after_p":
                    st ^= (mask << (8 * (15 - pos)))
            st ^= rk[r]
            if do_fault and r == fr and where == "after_ark":
                st ^= (mask << (8 * (15 - pos)))
        return st & T.MASK_B
    return run(False), run(True)


def bytes_diff(a, b):
    d = a ^ b
    return [(i, (d >> (8 * (15 - i))) & 0xFF) for i in range(16) if (d >> (8 * (15 - i))) & 0xFF]


def inv_diff(c, cf, guess_rk16):
    """用猜测的末轮 rk 逆推末轮 S 输入差分（= P 层输出差分），返回 16 字节 list。
    v10.1 / F10：显式以 guess 为参数，便于做「真 rk vs 随机错 rk」对照。"""
    xa, xb = c ^ guess_rk16, cf ^ guess_rk16
    out = []
    for i in range(16):
        va, vb = (xa >> (8*(15-i))) & 0xFF, (xb >> (8*(15-i))) & 0xFF
        inv = T.S1_INV if T.assign(i, T.ROUNDS) else T.S0_INV
        out.append(inv[va] ^ inv[vb])
    return out


def mds_column_ok(d):
    """MDS 列关系联合判据：4 个非零字节须在同一列 c，且值向量 = MDS[:,j]·δ（某 j, δ≠0）。
    这才是 DFA 逆推的真实筛除力来源（4 字节联合，不是零差分字节）。"""
    nz = [(i, v) for i, v in enumerate(d) if v]
    if len(nz) != 4: return False
    c = nz[0][0] // 4
    if any(i // 4 != c for i, _ in nz): return False
    vec = [d[4*c+r] for r in range(4)]
    for j in range(4):
        for delta in range(1, 256):
            if all(vec[r] == T.gf8_mul(T.MDS[r][j], delta) for r in range(4)):
                return True
    return False


def main():
    t0 = time.time()
    log("="*78)
    log("TWILL v10 · 故障注入（DFA）/ 侧信道面评估")
    log("="*78)
    master = int("0123456789ABCDEF"*4, 16)
    rk = T.key_schedule(master)

    sec("1. 结构前提")
    log(f"  ROUNDS={T.ROUNDS}，末轮不做 P 层；P 层 = 字节 PBox（单 16-循环，列完备） + 4×4 MDS（分支数 5）")
    log("  标准 SPN DFA：在倒数第 2 轮 P 层之前注入单字节故障 ⇒ 差分经 MDS 扩散到该列 4 字节，")
    log("  经 PBox 重排到 4 个分散位置，再过末轮 S 层（非线性）与 ARK，出密文。")
    log("  攻击者持 (C,C')，逐字节猜末轮 rk 使逆推的 S 输入差分满足「4 字节列结构」。")

    sec("2. 实测：不同注入点的密文差分结构（200 组随机明文/位置/故障值）")
    import random
    random.seed(20261219)
    for where in ("after_s", "after_p", "after_ark"):
        for fr in (T.ROUNDS-2, T.ROUNDS-1, T.ROUNDS):
            cnt = collections.Counter()
            cols = collections.Counter()
            for _ in range(200):
                pt = random.getrandbits(128)
                pos = random.randrange(16)
                mask = 1 << random.randrange(8)   # 单 bit 故障
                a, b = enc_fault2(pt, rk, (fr, where), pos, mask)
                d = bytes_diff(a, b)
                cnt[len(d)] += 1
                # 受影响字节的列归属（位置 i → 列 i//4）
                cols[tuple(sorted(set(i//4 for i, _ in d)))] += 1
            dist = dict(sorted(cnt.items()))
            log(f"  r={fr:2d} {where:9s}: 密文差分字节数分布 {dist}"
                + ("   ← 末轮无 P 层，注入点不存在" if (fr == T.ROUNDS and where == "after_p") else ""))
            log(f"      受影响列组合 top2: {cols.most_common(2)}")

    sec("3. DFA 恢复末轮轮密钥的复杂度（v10.1 / F10 判据修正）")
    log("  单 bit 故障注入倒数第 2 轮 (r=15) after_s：实测密文差分恒为 4 字节、集中单列组合")
    log("  （分布 {4:200}，列组合随注入位置变化）；r=14 after_s 才扩散到全 16 字节。")
    log("  末轮无 P 层 ⇒ 密文差分 = S(末轮输入) 差分；逐字节猜 rk[16][i]：C_i ^ rk_i → 逆 S →")
    log("  得末轮输入差分（= P 层输出差分）。**零密文差分字节对任意 rk 猜测都给零逆推差分**，")
    log("  不提供任何筛除力（v10 原稿「12 个零差分字节提供强筛除」是错的，已删）。")
    log("  真实筛除力只在 4 个非零字节，且必须**联合**满足 MDS 列关系：")
    log("  这 4 字节在同一列 c，值向量须为 MDS[:,j]·δ（某 j、δ≠0）；")
    log("  等价地，在 256^4=2^32 的 4 字节 rk 组合里只有约 4×255≈2^10 个合法解。")
    log("  每非零字节 256 候选约 1~2 个存活 ⇒ 单次故障给出约 2^12 量级工作量，")
    log("  但**机制是 4 字节 MDS 联合一致性 + 多故障一致性**，不是零字节筛除。")
    # 对照实验：真 rk 与随机错 rk 在「≤4 非零」旧判据 / MDS 联合新判据下的通过率
    true_rk = rk[T.ROUNDS]
    false_rk = random.getrandbits(128)
    cnt = {"true_le4": 0, "false_le4": 0, "true_mds": 0, "false_mds": 0}
    total = 200
    for _ in range(total):
        pt = random.getrandbits(128)
        pos = random.randrange(16); mask = 1 << random.randrange(8)
        a, b = enc_fault2(pt, rk, (T.ROUNDS-1, "after_s"), pos, mask)
        dt, df = inv_diff(a, b, true_rk), inv_diff(a, b, false_rk)
        if sum(1 for v in dt if v) <= 4: cnt["true_le4"] += 1
        if sum(1 for v in df if v) <= 4: cnt["false_le4"] += 1
        if mds_column_ok(dt): cnt["true_mds"] += 1
        if mds_column_ok(df): cnt["false_mds"] += 1
    log(f"  实测对照（{total} 组）：真 rk 旧判据 ≤4 非零 {cnt['true_le4']}/{total}，"
        f"随机错 rk 旧判据 {cnt['false_le4']}/{total} ⇒ 旧判据是空验证")
    log(f"  MDS 联合判据：真 rk {cnt['true_mds']}/{total}，随机错 rk {cnt['false_mds']}/{total} ⇒ 有效筛除")
    assert cnt["true_mds"] == total and cnt["false_mds"] == 0, "F10 判据对照实验失败"

    sec("4. 为什么这不等于攻破 TWILL")
    log("  (a) rk[16] 是**派生轮密钥**，不是 256-bit 主密钥。编排含 SBox 的 STIR=6 非线性搅拌，")
    log("      从轮密钥反推主密钥 ≥2^128（v9 结构层结论），且每次 CTR 会话用 HKDF 派生独立 ke/km。")
    log("  (b) AEAD 封装：DFA 产生的错误密文 HMAC 校验失败即被丢弃，攻击者拿不到 (C,C') 的认证通过路径；")
    log("      需要物理级故障绕过/故障 tag 比较，属实现层威胁，不在算法层。")
    log("  (c) 防护措施（未实现，清单项）：密文/明文双次计算比较、逆运算校验、")
    log("      故障检测冗余轮、infective countermeasure；bit-sliced 版天然可做 32 路投票。")
    log("  ⇒ DFA 在**裸分组函数**上可恢复末轮轮密钥，但对完整 AEAD 会话不构成主密钥泄露；")
    log("    功耗/电磁/时序故障面仍需硬件实测，本脚本只做算法层结构评估。")

    sec("5. 侧信道面汇总（v10 新增项）")
    log("  · cache-timing：查表版 S0/S1 各 256 B，4~8 条缓存行，已有 rdtsc 冷/热实测（twill_ct.txt）")
    log(f"  · 恒时替代：bitsliced 32 路约 8.1 MiB/s；v10 新增整轮 SIMD（pshufb，表在寄存器）")
    log("    ⇒ 无数据相关内存索引，顺带消除 cache-timing 面，吞吐高于查表版（见 twill_simd.txt）")
    log("  · 功耗/电磁/DFA：本轮给出算法层 DFA 结构复杂度；功耗/电磁/实际故障注入需硬件平台")
    log("  · 掩码（ISW 等）：505 门轻量 MDS 的价值在未来掩码实现，尚未落地")
    log(f"总耗时 {time.time()-t0:.1f}s")
    open(docs("twill_dfa.txt"), "w", encoding="utf-8").write("\n".join(OUT)+"\n")

if __name__ == "__main__":
    main()
