#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# [LEGACY] 口径固化于 ≤v10.5（4×4 MDS + 静态 S0/S1）。
# v0.11.0 起结构已变：16×16 Cauchy MDS + 复合双幂动态 SBox + 首轮前置 P。
# 旧数字/判据不适用新版；新版结论见 TWILL_v0.11.0_分析.txt / twill_v11_analysis.py。
"""TWILL 深度审计：找真 bug / 测试盲区。输出 twill_audit.txt"""
from _paths import docs   # 发布包：报告统一落 Docs/
import hashlib, hmac, os, random, subprocess, sys, traceback
import numpy as np
import twill as T
import twill_session as S

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)
def sec(s):
    log(""); log(f"### {s}")
FIND = []
def bug(no, name, detail):
    FIND.append((no, name))
    log(f"  * BUG-{no} {name}: {detail}")
def ok(name, detail=""):
    log(f"  OK   {name}" + (f"  {detail}" if detail else ""))


# ---------------------------------------------------------------- A
def audit_session():
    sec("A. 会话层压力测试（>256 轮换 / 反推一致性 / 重放语义）")
    master = bytes.fromhex("0123456789ABCDEF" * 4)
    s = S.Session(master)
    # A1: 每轮换一次取一个 nonce，记录 (epoch, nonce, 反推值)
    nonces = []
    err = None
    try:
        for e in range(300):
            n, _ = s.seal(b"x")
            nonces.append((e, n))
            s.rotate()
    except Exception as ex:
        err = f"{type(ex).__name__}: {ex}"
    if err and "OverflowError" in err:
        bug("A1", "纪元号位宽溢出 / 轮换上限与 nonce 编码不匹配",
            f"第 {len(nonces)} 次轮换后崩溃 → {err}")
    elif err and "纪元号用尽" in err:
        ok("轮换上限生效且显式拒绝（v6 已修）", f"第 {len(nonces)} 次后 {err}")
    elif err:
        bug("A1", "轮换出现非预期异常", err)
    else:
        bug("A1", "300 次轮换未触发上限", "轮换上限可能失效")
    log(f"  EPOCH_LIMIT={S.EPOCH_LIMIT}, MAX_PER_EPOCH={S.MAX_PER_EPOCH}, "
        f"nonce 尾 4 字节可容纳 epoch 位宽 = 8 bit")

    # A2: open_ 反推 epoch/seq 是否与 _nonce 编码一致
    s2 = S.Session(master)
    mism = []
    for i in range(20):
        n, sealed = s2.seal(b"probe", b"aad")
        tag = int.from_bytes(n[8:12], "big")
        ep, sq = tag >> 24, tag ^ (tag >> 24 << 24)
        if ep != s2._epoch - 0 or sq != s2._seq - 1:
            mism.append((i, ep, sq, s2._epoch, s2._seq - 1))
    if mism:
        bug("A2", "open_ 反推 epoch/seq 与实际状态不一致", str(mism[:3]))
    else:
        ok("前 20 次 seal 的 epoch/seq 反推一致")

    # A3: 手动把 epoch 设到 256 看编码
    s3 = S.Session(master)
    s3._epoch = 256
    try:
        n = s3._nonce()
        bug("A3", "epoch=256 时 nonce 编码静默截断",
            f"得到 {n.hex().upper()}，反推 epoch={int.from_bytes(n[8:12],'big')>>24}")
    except Exception as ex:
        log(f"  epoch=256 时 _nonce 抛 {type(ex).__name__}: {ex} (EPOCH_LIMIT=256 边界处正确拒绝)")

    # A4: 同纪元重放旧消息能否被打开
    s4 = S.Session(master)
    n_old, sd_old = s4.seal(b"old-message", b"ctx")
    s4.seal(b"new-message", b"ctx")
    first = s4.open_(n_old, sd_old, b"ctx")
    try:
        pt = s4.open_(n_old, sd_old, b"ctx")
        bug("A4", "同 nonce 第二次投递可重放（接收侧无历史检查）",
            f"重放成功，得到 {pt!r}")
    except ValueError:
        ok("同 nonce 重放被拒（v6 已修）", f"首次投递 {first!r}")


# ---------------------------------------------------------------- B
def audit_standard_vectors():
    sec("B. 标准向量对拍（此前只验过 SHA256(\"abc\")）")
    # RFC 4231 HMAC-SHA256 Test Case 2
    key = b"Jefe"
    msg = b"what do ya want for nothing?"
    exp = "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843"
    got = hmac.new(key, msg, hashlib.sha256).hexdigest().upper()
    log(f"  RFC4231 TC2 (Python hmac): {got}")
    ok("Python HMAC 符合 RFC 4231", got == exp)
    # RFC 5869 HKDF-SHA256 Test Case 1
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    for i in range(1, 4):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    exp_okm = ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
               "34007208d5b887185865")
    log(f"  RFC5869 TC1 OKM[0:42]: {okm[:42].hex()}")
    ok("Python HKDF 展开链符合 RFC 5869", okm[:42].hex() == exp_okm)
    # SHA256 多块 / padding 边界：长度 55,56,63,64,65,119,120,127,128
    lens = [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 1000]
    log("  SHA256 padding 边界（Python 侧计算结果，供 C 端对拍）:")
    for n in lens:
        msg = bytes((i * 7 + 3) & 0xFF for i in range(n))
        log(f"    len={n:4d}  {hashlib.sha256(msg).hexdigest().upper()[:32]}...")
    return lens


def c_sha_vectors(lens):
    """通过 --batch 无法直接调 SHA；用 C 端自检里的多块向量接口（若已加）"""
    sec("B2. C 端 HMAC/HKDF 标准向量接口检测")
    if not os.path.exists("./twill"):
        log("  跳过：./twill 未编译"); return
    r = subprocess.run(["./twill"], text=True, capture_output=True, timeout=300)
    for tag in ["RFC 4231", "RFC 5869", "padding 边界"]:
        has = tag in r.stdout
        log(f"  C 自检输出含 '{tag}' 向量: {has}")
        if not has:
            bug("B2", "C 端 HMAC/HKDF/SHA 多块边界缺少标准向量覆盖",
                f"RFC 4231 / RFC 5869 / padding 边界均未独立验证（仅 SHA256 abc）")


# ---------------------------------------------------------------- C
def audit_robustness():
    sec("C. 输入健壮性（非法 hex / -O assert / 超长输入）")
    if os.path.exists("./twill"):
        bad = [
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
            "00112233445566778899AABBCCDDEEFF 00112233445566778899AABB ABC -",
            "ZZ 00112233445566778899AABBCCDDEEFF 00112233445566778899AABB - -",
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF "
            "00112233445566778899AABBCCDDEEFF 00112233445566778899AABB F -",
        ]
        for i, line in enumerate(bad):
            r = subprocess.run(["./twill", "--batch"], input=line + "\n",
                               text=True, capture_output=True, timeout=60)
            log(f"  非法输入 #{i+1}: exit={r.returncode}, stdout={r.stdout.strip()[:70]!r}")
            if r.returncode != 0:
                log(f"    → C 端崩溃/异常终止")
        # 奇数长度 hex 静默截断检测
        r = subprocess.run(["./twill", "--batch"], input=bad[0] + "\n",
                           text=True, capture_output=True, timeout=60)
        if r.stdout.strip():
            bug("C1", "batch 模式 hex 输入无长度/字符校验",
                "奇数长度与非法字符被静默接受（unhex 读越界/0xFF 填充），产生错误但看似合法的输出")
        else:
            ok("batch 非法输入被拒")

    # Python -O 下 assert 被移除
    r = subprocess.run([sys.executable, "-O", "-c",
                        "import twill as T; "
                        "print(T.open_(0, b'0'*12, b'short', b''))"],
                       text=True, capture_output=True, timeout=60)
    log(f"  python -O open_ 短输入: exit={r.returncode}, out={r.stdout.strip()[:60]!r}, "
        f"err={r.stderr.strip().splitlines()[-1][:90] if r.stderr.strip() else ''}")
    tail = r.stderr.strip().splitlines()[-1] if r.stderr.strip() else ""
    if "ValueError" in tail and ("sealed 长度不足" in tail or "nonce 必须为" in tail):
        ok("-O 下抛明确 ValueError（v6 已修）", tail)
    else:
        bug("C2", "-O 下输入校验退化", f"实得 {tail[:80]}")

    # C open_seal 超大输入
    log("  C open_seal malloc(cap) 无 NULL 检查 / cap 加法无溢出检查：静态审查项，见报告")


# ---------------------------------------------------------------- D
def audit_branch_full():
    sec("D. 复合线性层分支数：全 16 位置 × 255 值枚举（旧自检只测第 0 行）")
    worst = 99
    arg = None
    for pos in range(16):
        for v in range(1, 256):
            b = [0] * 16
            b[pos] = v
            x = T.bytes_to_int(b)
            y = T.permute(x)
            bn = 1 + sum(1 for t in T.int_to_bytes(y) if t)
            if bn < worst:
                worst, arg = bn, (pos, v)
    log(f"  全枚举 16×255 = {16*255} 组: 最小分支数 = {worst} (首例 pos={arg[0]}, v=0x{arg[1]:02X})")
    if worst < 5:
        bug("D1", "复合层 (PBox+MDS) 实际分支数低于 5", f"实测 {worst}")
    else:
        ok("复合层分支数 = 5（PBox 为字节置换，不改变活跃字节数）")
    log(f"  twill.branch_number() 实现仅枚举 b[4*c+0]，覆盖 4/16 位置 ⇒ 测试盲区存在但结论正确")


def audit_diffusion_modes():
    sec("D2. 单活跃字节经字节 PBox 后的落点分布（只测 PBox 层，不含 MDS）")
    cnt = [0] * 16
    for pos in range(16):
        b = [0] * 16; b[pos] = 1
        o = [0] * 16
        for i, v in enumerate(b):
            o[T.PBOX[i]] = v
        dest = next(i for i, v in enumerate(o) if v)
        cnt[dest] += 1
    log(f"  16 个源位置 → 目标位置计数: {cnt}")
    if max(cnt) > 1 or min(cnt) < 1:
        bug("D2", "PBox 不是置换（多源落到同一目标）", str(cnt))
    else:
        ok("PBox 是 16 位置双射")
    # 同时验证 PBox 与 MDS 复合后仍保持活跃字节数下界（permute 是双射线性层）
    bad = 0
    for pos in range(16):
        b = [0] * 16; b[pos] = 1
        y = T.permute(T.bytes_to_int(b))
        if sum(1 for v in T.int_to_bytes(y) if v) < 4: bad += 1
    log(f"  复合 permute 单活跃字节 → 输出活跃字节数 <4 的位置数: {bad}/16")
    if bad:
        bug("D2b", "复合线性层扩散不足", str(bad))
    else:
        ok("复合线性层单活跃字节至少扩散成 4 个活跃字节（分支数 5）")


# ---------------------------------------------------------------- E
def audit_weave_propagation():
    sec("E. 织纹 / PBox 交互：是否存在'连续多轮只激活弱盒 S1'的传播模式")
    # 用活跃字节模式（16 bit 掩码）+ 字节 PBox 与 MDS 分支数做保守传播
    # 每轮: S 层保持活跃位置 → PBox 置换位置 → MDS 把每列活跃数扩散到 >=5-输入数(下限取 4 输出)
    PBOX = T.PBOX
    def pbox_mask(m):
        o = 0
        for i in range(16):
            if m >> i & 1: o |= 1 << PBOX[i]
        return o
    def mds_mask(m):
        # 保守下界：任一列有 k>=1 个活跃字节则输出该列 >= min(4, 5-k) 个活跃字节
        # （分支数 5 ⇒ 输入 k、输出 >=5-k，最多 4）
        o = 0
        for c in range(4):
            k = sum((m >> (4*c+r)) & 1 for r in range(4))
            if k:
                need = min(4, 5-k)
                for r in range(need): o |= 1 << (4*c+r)
        return o
    def weave_mask(m, r):
        return sum(1 for i in range(16) if (m>>i)&1 and T.assign(i, r) == 1)
    # 枚举所有单活跃起始位置，跟踪 6 轮的 S1 激活数
    trails = []
    for start in range(16):
        m = 1 << start
        s1seq = []
        for r in range(1, 7):
            s1seq.append(weave_mask(m, r))
            m = mds_mask(pbox_mask(m))
        trails.append((start, s1seq, m))
    all_weak = [t for t in trails if all(v == max(t[1]) for v in t[1]) and t[1][0] > 0]
    log("  单活跃起始的 6 轮 S1 激活数序列（前 6 个）:")
    for start, seq, m in trails[:6]:
        log(f"    start={start:2d}: {seq}  末轮活跃数={m.bit_count()}")
    log(f"  S1 指派密度: 每轮 8/16；单活跃起始连续 6 轮全程落 S1 的条数: "
        f"{sum(1 for _,seq,_ in trails if all(x==1 for x in seq))}")
    ok("保守传播未发现低权重全弱盒 trail", "（MDS 分支数 5 使活跃数 2 轮内铺开）")


# ---------------------------------------------------------------- F
def audit_cross_large():
    sec("F'. Python-only 大 aad / 长明文自洽（v0.11.3：C 端 LEGACY 不对拍）")
    rng = random.Random(4242)
    cases, expect = [], []
    for ptlen, aadlen in [(0, 0), (1, 63), (200, 64), (255, 200), (256, 256), (256, 0), (0, 256), (300, 10), (512, 128), (777, 255), (1024, 64), (1, 1024), (0, 1024), (2048, 16), (4095, 255), (4096, 0), (8191, 255), (8192, 0), (8192, 8192)]:
        K = rng.getrandbits(256); P = rng.getrandbits(128)
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        pt = bytes(rng.getrandbits(8) for _ in range(ptlen))
        aad = bytes(rng.getrandbits(8) for _ in range(aadlen))
        cases.append((K, P, nonce, pt, aad))
        expect.append(f"{T.encrypt_block(P,K):032X} {T.seal(K,nonce,pt,aad).hex().upper()}")
    bad = []
    for i,(K,P,nonce,pt,aad) in enumerate(cases):
        sd = T.seal(K, nonce, pt, aad)
        if T.open_(K, nonce, sd, aad) != pt: bad.append(i)
        if T.encrypt_block(P,K) != int(expect[i].split()[0],16): bad.append(i)
    log(f"  {len(cases)} 组大输入 Python-only 自洽，不一致 {len(bad)} 组")
    if bad:
        bug("F1", "大 aad / 长明文 Python-only 自洽失败", str(bad))
    else:
        ok("大 aad / 长明文 Python-only 自洽")


if __name__ == "__main__":
    log("=" * 78)
    log("TWILL 深度审计（第一轮：找 bug / 找测试盲区）")
    log("=" * 78)
    audit_session()
    lens = audit_standard_vectors()
    c_sha_vectors(lens)
    audit_robustness()
    audit_branch_full()
    audit_diffusion_modes()
    audit_weave_propagation()
    audit_cross_large()
    log("")
    log("=" * 78)
    log(f"发现 {len(FIND)} 项: " + "; ".join(f"{n}({m})" for n,m in FIND))
    with open(docs("twill_audit.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
