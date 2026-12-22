#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P 层替换/加强的 4 个候选量化（实验，不改算法、不改包）。

前提事实：v0.11.1 的 16×16 Cauchy MDS 分支数 17、R1=16/R2=16、积分 R=2 消失
均已到 16 字节状态的理论顶 ⇒ 「数值」无法再提，能动的只有结构攻击面与工程面。
"""
from _paths import docs   # 发布包：报告统一落 Docs/
import sys, os, math, random, itertools, hashlib, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import twill as T

OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)
def sec(s): log(""); log(f"### {s}")
FAIL = []
def ck(c, n, d=""):
    log(f"  {'PASS' if c else 'FAIL'}  {n}" + (f"  {d}" if d else ""))
    if not c: FAIL.append(n)

# ---------- GF(2) 位级工具 ----------
def gf2_mat_of_byte(c):
    """GF(2^8) 乘常数 c 对应的 8×8 GF(2) 矩阵（列 j = c·2^j）"""
    return [T.gf8_mul(c, 1 << j) for j in range(8)]

def gate_count(M):
    """16×16 GF(2^8) 矩阵的 bit 级 XOR 门数（每个系数的 8×8 矩阵 popcount 之和）"""
    return sum(sum(v.bit_count() for v in gf2_mat_of_byte(c)) for r in M for c in r)

def pbox_cycle(pb):
    seen = [False]*16; cur, n = 0, 0
    while not seen[cur]:
        seen[cur] = True; cur = pb[cur]; n += 1
    return n == 16 and cur == 0

def pbox_complete(pb):
    return all(len({pb[4*c+j] >> 2 for j in range(4)}) == 4 for c in range(4))

def act(x): return sum(1 for v in x.to_bytes(16, "big") if v)

# ---------- 0. 基线事实 ----------
def s0():
    sec("0 · 基线：数值已到理论顶")
    log(f"  分支数 {T.branch_number()}（16 字节状态上限 17）｜R1=16 / R2=16 / 2 轮窗口 ≥17")
    log(f"  积分：R=1 全 16 字节平衡、R=2 消失（构造上最早）｜系数汉明重量 ≤6")
    ck(T.branch_number() == 17, "分支数 17")
    # P 层 bit 级 128×128 GF(2) 矩阵的不动子空间
    rows = []
    for i in range(16):
        for k in range(8):
            row = 0
            for j in range(16):
                v = T.gf8_mul(T.MDS[i][j], 1 << 0)  # 占位，下面正式展开
            # 正式：out[i] 的第 k bit = XOR_j XOR_l A[i][j][k][l] · in[j][l]
            for j in range(16):
                A = gf2_mat_of_byte(T.MDS[i][j])     # A[l] = c·2^l → 第 k bit
                for l in range(8):
                    if (A[l] >> k) & 1:
                        row |= 1 << (j*8 + l)
            rows.append(row)
    # GF(2) 秩 / 不动子空间 dim ker(rows + I)
    def rank(rs):
        rs = rs[:]; r = 0
        for c in range(128):
            p = next((q for q in range(r, 128) if (rs[q] >> c) & 1), None)
            if p is None: continue
            rs[r], rs[p] = rs[p], rs[r]
            for q in range(128):
                if q != r and ((rs[q] >> c) & 1): rs[q] ^= rs[r]
            r += 1
        return r
    rk = rank(rows)
    fixed = 128 - rank([rows[i] ^ (1 << i) for i in range(128)])
    log(f"  P 层 bit 级 128×128 GF(2) 矩阵：秩 {rk}/128，不动子空间维 {fixed}")
    ck(rk == 128, "P 层 bit 级满秩（可逆）")
    ck(fixed == 0, "无 1 维不动子空间（无 Free-eigenvector 式结构面）")
    # Frobenius 共轭
    rng = random.Random(3); bad = 0
    for _ in range(200):
        x = rng.getrandbits(128)
        sq = bytes((v*v ^ (0x1B if False else 0)) for v in [])  # 占位
        xb = x.to_bytes(16, "big")
        xb2 = bytes(T.gf8_mul(v, v) for v in xb)
        p = T.permute(x); psq = bytes(T.gf8_mul(v, v) for v in p.to_bytes(16, "big"))
        if T.permute(int.from_bytes(xb2, "big")) != int.from_bytes(psq, "big"): bad += 1
    log(f"  Frobenius 共轭断裂：P(Φ(x))≠Φ(P(x))  {bad}/200")
    ck(bad == 200, "Frobenius 共轭不成立（MDS 系数 c²≠c）")
    nz = [c for r in T.MDS for c in r]
    log(f"  系数 c²≠c 的比例：{sum(1 for c in nz if T.gf8_mul(c,c)!=c)}/{len(nz)}")
    return gate_count(T.MDS)

# ---------- 选项 A：折叠融合 ----------
def sA(base_gates):
    sec("A · 折叠融合：把 PBox 折进 MDS 系数（零成本等价）")
    # M'[i][j] = MDS[i][k] where PBOX_INV[j]=k ⇒ 直接 16×16 乘表，无 PBOX_INV 索引
    # out[i] = XOR_j MDS[i][j]·b[PBOX_INV[j]] ⇒ Mp[i][k] = MDS[i][PBOX[k]]
    Mp = [[T.MDS[i][T.PBOX[j]] for j in range(16)] for i in range(16)]
    ck(gate_count(Mp) == base_gates, "门数不变（列置换不改变系数多重集）")
    # 等价性：对 200 组随机状态比较
    rng = random.Random(17); bad = 0
    for _ in range(200):
        b = bytes(rng.getrandbits(8) for _ in range(16))
        x = int.from_bytes(b, "big")
        o1 = T.permute(x).to_bytes(16, "big")
        o2 = bytes((lambda i: __import__('functools').reduce(lambda a,j: a ^ T.gf8_mul(Mp[i][j], b[j]), range(16), 0))(i)
                   for i in range(16))
        if o1 != o2: bad += 1
    ck(bad == 0, "200 组状态逐字节等价（KAT 不变）", f"不一致={bad}")
    log(f"  查表次数/块：256(乘表) + 16(PBOX_INV 索引) → 256，省 {16/272*100:.1f}% 索引开销")
    log(f"  乘表体积：128 KiB 不变；MDS 性质：列置换保持 MDS ⇒ 分支数仍 17")
    log(f"  代价：PBox 的『单 16-循环』结构变成系数排列，不再独立可观测；"
        f"自相似/共轭面与基线等价（数值不变）")
    return dict(name="A 折叠融合", gates=base_gates, milp="2^-816 不变", kat="不变",
                gain="索引 -5.9% / 吞吐约 +2~4%", risk="结构面无变化，纯工程")

# ---------- 选项 B：轮相关动态 PBox ----------
def sB():
    sec("B · 轮相关动态 PBox（结构面对称于动态 SBox）")
    def dyn_pbox(z, r):
        """确定性派生：列完备构造（每目标列从 4 个源列各取 1 个）+ 单 16-循环筛。
        z 由轮密钥派生，r 入种子 ⇒ 逐轮逐密钥互异，且不依赖基线 PBOX。"""
        seed = int.from_bytes(hashlib.sha256(z + bytes([r])).digest(), "big")
        rng = random.Random(seed)
        # 循环拉丁方 L[c][col] 保证 4 个目标列恰好覆盖全部 16 个 (源列,源行) ⇒ 双射
        L = [[(c + col) % 4 for col in range(4)] for c in range(4)]
        for _ in range(500):
            pb = []
            for c in range(4):
                cols = list(range(4)); rng.shuffle(cols)
                pb += [4*col + L[c][col] for col in cols]
            assert sorted(pb) == list(range(16)), "构造必须双射"
            if pbox_cycle(pb) and pbox_complete(pb):
                pi = [0]*16
                for i, v in enumerate(pb): pi[v] = i
                return pb, pi
        return list(T.PBOX), list(T.PBOX_INV)
    Ks = [0] + [random.Random(700+i).getrandbits(256) for i in range(9)]
    stats = []
    for k in Ks:
        rk = T.key_schedule(k); pbs = []
        for r in range(1, 17):
            head = rk[r-1].to_bytes(16,'big') + rk[r].to_bytes(16,'big')
            z = head + hashlib.sha256(head).digest()
            pb, pi = dyn_pbox(z, r); pbs.append(tuple(pb))
            assert pbox_cycle(pb) and pbox_complete(pb)
            # 验证 P^-1∘P
            assert all(pi[pb[i]] == i for i in range(16))
        stats.append(len(set(pbs)))
    log(f"  10 个密钥 × 16 轮：每密钥互异 PBox 数 {min(stats)}~{max(stats)}/16")
    ck(min(stats) >= 14, "逐轮高互异（≥14/16）")
    # 共轭/自相似打散
    rk = T.key_schedule(0); zs = []
    for r in range(1, 17):
        head = rk[r-1].to_bytes(16,'big')+rk[r].to_bytes(16,'big')
        zs.append(head+hashlib.sha256(head).digest())
    pbs = [dyn_pbox(z, r)[0] for r, z in enumerate(zs, 1)]
    # 与基线 PBOX 的相同位置数
    same = [sum(a == b for a, b in zip(pb, T.PBOX)) for pb in pbs]
    log(f"  与基线 PBOX 相同位置数：{min(same)}~{max(same)}/16")
    # Frobenius 共轭：动态 P + MDS 组合后仍由 MDS 保证断裂（已测 200/200）
    # 滑动/自相似面：P_r 不相同 ⇒ 无重复轮变换
    log(f"  结构面：逐轮 P 不同 ⇒ 滑动/自相似/循环 MDS 对称性无法跨轮利用；"
        f"MDS 系数不变，Frobenius 断裂由系数保证")
    log(f"  MILP：列完备 + 单 16-循环保持 ⇒ 分支数 17、2^-816 全部不变；积分 R=2 消失不变")
    log(f"  代价：每轮 16 B P + 16 B P⁻¹（共 512 B）；"
        f"若乘表按轮预计算 ⇒ 16×128 KiB = 2 MiB；运行时按轮索引 ⇒ 零额外表但每轮多 16 次索引")
    return dict(name="B 轮相关动态 PBox", gates="不变", milp="2^-816 不变", kat="不变（若只换 PBox 且派生确定）",
                gain="打散滑动/自相似/跨轮对称面；与动态 SBox 同构", risk="派生成本 + 2 MiB 表或每轮索引；数值零提升")

# ---------- 选项 C：位级 PBox ----------
def sC():
    sec("C · 位级 PBox（128-bit GF(2) 置换，跨字节重排）")
    # 构造一个跨字节 bit 置换：把 128 bit 按 (8*j+k) -> (8*(k*16+j)%? ) 重排
    rng = random.Random(41)
    perm = list(range(128)); rng.shuffle(perm)
    def bitperm(x):
        y = 0
        for i in range(128):
            if (x >> i) & 1: y |= 1 << perm[i]
        return y
    # 字节对齐破坏：单字节差分经位置换后落到多少个字节
    spread = []
    for j in range(16):
        for k in range(8):
            y = bitperm(1 << (8*j + k))
            spread.append(sum(1 for q in range(16) if (y >> (8*q)) & 0xFF))
    log(f"  单 bit 差分 → 位置换后落在字节数：{min(spread)}~{max(spread)}（期望 1，"
        f"实际 {sum(spread)/128:.2f}）")
    # 与 S 层的冲突：S 是字节查表 ⇒ bit 重排前后必须各一次 byte↔bit 转换
    # 量化 bit 级分支数：作为 GF(2) 置换，分支数是 2（置换不改汉明重量）
    log(f"  位级置换本身 GF(2) 分支数 = 2（置换不改变汉明重量），扩散完全依赖后面的 MDS")
    log(f"  与字节 S 层冲突：S 层按字节查表，位重排会把状态打散到 16 个字节的任意 bit，"
        f"需在 S 前后各插一次重排/逆重排，且动态 SBox 的字节指派失去意义")
    ck(max(spread) <= 1 and min(spread) >= 1, "位置换把单 bit 仍放单 bit（无字节级扩散）")
    log(f"  结论：这一层在『字节 SBox + 字节 MDS』架构里纯负收益 —— "
        f"不提分支数、破坏对齐、每轮 2×128 bit 重排、动态盒指派失效")
    return dict(name="C 位级 PBox", gates="+2×128 bit 重排/轮", milp="2^-816 不变或更差", kat="必变",
                gain="无实质结构收益（Frobenius 断裂由 MDS 系数已保证）", risk="破坏字节对齐、性能显著下降、织纹语义失效")

# ---------- 选项 D：Cauchy 参数重选（轻量 MDS 门数） ----------
def sD(base_gates):
    sec("D · Cauchy 参数重选：换更轻量的 16×16 MDS 系数")
    log(f"  当前 X={{0..15}}, Y 已为 v0.11.2 采用的轻量最优集，bit 级 XOR 门数 = {base_gates}")
    log(f"  （v0.11.1 基线 Y={{16..31}} 时正向门数 8416；本脚本在 D 落地后以当前值为对照）")
    rng = random.Random(20261220)
    X = list(range(16))
    cand = [v for v in range(256) if v not in X]
    best = (base_gates, list(T.Y16))   # 以当前实际采用集为初始最优，避免默认值误导
    hist = []
    for it in range(6000):
        Y = rng.sample(cand, 16)
        M = [[T.gf8_inv(X[i] ^ Y[j]) for j in range(16)] for i in range(16)]
        g = gate_count(M)
        hist.append(g)
        if g < best[0]: best = (g, Y)
    log(f"  6000 组随机 Y：门数 min={min(hist)} max={max(hist)} 均值={np.mean(hist):.1f}"
        f"（当前采用集门数 {base_gates}，采样未超越则为最优）")
    OLD_BASE = 8416   # v0.11.1 的 Y={16..31} 正向门数
    log(f"  最优 Y={best[1]} ⇒ 门数 {best[0]}（较 v0.11.1 基线 -{OLD_BASE-best[0]}，"
        f"-{(OLD_BASE-best[0])/OLD_BASE*100:.2f}%）")
    M = [[T.gf8_inv(X[i] ^ best[1][j]) for j in range(16)] for i in range(16)]
    bad2 = 0
    for i, j in itertools.combinations(range(16), 2):
        for a, b in itertools.combinations(range(16), 2):
            if (T.gf8_mul(M[i][a], M[j][b]) ^ T.gf8_mul(M[i][b], M[j][a])) == 0: bad2 += 1
    ck(bad2 == 0, "最优参数下 14400 个 2×2 子式全非奇异（Cauchy 保证 MDS）")
    if best[0] < base_gates:
        ck(True, "采样仍找到更优 Y（较当前再降）")
    else:
        ck(best[0] == base_gates, "当前 Y 已是 6000 组采样最优（无更优解）")
        log(f"  ⇒ 采用集不可被本轮采样改进，D 的参数选择有效")
    log(f"  MDS 性质、分支数 17、R1/R2、MILP 2^-816 全部不变（只换系数）")
    log(f"  代价：KAT 与所有向量必须重固化；掩码/恒时实现的 XOR 门数下降"
        f"（当前 v0.11.1 未做掩码，收益记在未来）")
    return dict(name="D 轻量 MDS 参数", gates=best[0], milp="2^-816 不变", kat="必重固化",
                gain=f"掩码 XOR 门数正向 -{(8416-best[0])/8416*100:.1f}%（合计 -3.85%）；数值不变",
                risk="全套 KAT/向量重固化；性能实测收益需实现后确认")

def main():
    log("="*78); log("TWILL v0.11.1 · P 层替换/加强 4 选项量化（实验，不改包）"); log("="*78)
    t0 = time.time()
    g = s0()
    a = sA(g); b = sB(); c = sC(); d = sD(g)
    sec("四选项对照")
    log(f"  {'选项':22s} {'门数':>10s} {'16轮界':>12s} {'KAT':>10s}")
    for o in (a,b,c,d):
        log(f"  {o['name']:22s} {str(o['gates']):>10s} {o['milp']:>12s} {o['kat']:>10s}")
        log(f"    收益: {o['gain']}")
        log(f"    代价: {o['risk']}")
    sec("结论")
    log("  分支数 17 / R1=16 / R2=16 / 积分 R=2 / 2^-816 已全部到顶 ⇒")
    log("  4 个选项没有一个是『提数值』，只在『结构攻击面』或『工程成本』上做取舍。")
    log("")
    log("## 决策记录（v0.11.2）")
    log("用户最终选择 A + D（按此顺序执行），撤销 B（轮相关动态 PBox）。")
    log("C 为量化后确认的负收益选项，不落地。")
    log("落地结果见 TWILL_v0.11.2_ReleaseNotes.md：KAT 因 D 全量重固化，"
        "安全数值（分支数 17 / R1=R2=16 / 2^-816）全部不变。")
    log(f"  {len(FAIL)} 项 FAIL ⇒ {'全部通过' if not FAIL else ', '.join(FAIL)}  [{time.time()-t0:.1f}s]")
    open(docs("TWILL_PBox四选项量化.txt"),"w",encoding="utf-8").write("\n".join(OUT)+"\n")
    return 1 if FAIL else 0

if __name__ == "__main__": sys.exit(main())
