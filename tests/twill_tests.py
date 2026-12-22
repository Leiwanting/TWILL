#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TWILL 扩展测试套件（在自检 / 补充分析之外新增的 12 组测试）

跑法: python twill_tests.py            # v0.11.3 起 Python-only（C 端冻结在 ≤v0.11.2 LEGACY）
     python twill_tests.py --no-c     # 显式跳过 LEGACY C 端自检

v0.11.3 说明：Step B 的轮相关动态 PBox 只在 Python 实现，C 端不跟进；
C 端 twill.c / twill_ref.h / twill_kat.h 冻结于 v0.11.2，其自检仍独立全绿，
但不再与 Python 端做跨语言对拍（KAT 已分叉）。

输出同时写入 twill_test_report.txt。
"""

from _paths import docs   # 发布包：报告统一落 Docs/
import argparse
import hashlib
import math
import os
import random
import subprocess
import sys
import numpy as np
import twill as T

RNG = random.Random(20261218)
FAILED = []
LINES = []


def log(s=""):
    print(s)
    LINES.append(s)


def check(cond, name, detail=""):
    log(f"  {'OK  ' if cond else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))
    if not cond:
        FAILED.append(name)


def section(t):
    log("")
    log(f"### {t}")


# ---------------------------------------------------------------
def test_python_only_consistency(n=1200):
    """T01': Python-only 自洽（v0.11.3 起 C 端为 ≤v0.11.2 LEGACY，不做跨语言对拍）"""
    section("T01' Python-only 自洽（1200 组，C 端 LEGACY 不对拍）")
    lens = [0, 1, 15, 16, 17, 31, 32, 33, 48, 64]
    bad = 0
    for i in range(n):
        K = RNG.getrandbits(256)
        P = RNG.getrandbits(128)
        nonce = bytes(RNG.getrandbits(8) for _ in range(12))
        pt = bytes(RNG.getrandbits(8) for _ in range(lens[i % len(lens)]))
        aad = bytes(RNG.getrandbits(8) for _ in range(RNG.randrange(0, 20)))
        c = T.encrypt_block(P, K)
        if T.decrypt_block(c, K) != P: bad += 1
        sealed = T.seal(K, nonce, pt, aad)
        if T.open_(K, nonce, sealed, aad) != pt: bad += 1
    check(bad == 0, f"{n} 组分组往返 + AEAD seal/open 自洽", f"不一致={bad}")


def test_sac(ns=128):
    """T02: 严格雪崩准则 SAC —— 每个 (输入bit, 输出bit) 翻转频率二项均衡"""
    section("T02 严格雪崩准则 SAC（128×128 格）")
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    pts = [RNG.getrandbits(128) for _ in range(ns)]
    base = [T.encrypt_block(p, K) for p in pts]
    cnt = np.zeros((128, 128), dtype=np.int32)
    for i in range(128):
        e = 1 << i
        for p, c0 in zip(pts, base):
            diff = c0 ^ T.encrypt_block(p ^ e, K)
            for j in range(128):
                cnt[i, j] += (diff >> j) & 1
    exp = ns / 2
    chi = float(((cnt - exp) ** 2 / exp).sum())
    # 16384 格，df≈16383，显著阈值 ~ 16383+5*sqrt(2*16383)≈16790
    thr = 16383 + 5 * math.sqrt(2 * 16383)
    check(chi < thr, "SAC 整体卡方", f"χ²={chi:.1f} 阈值<{thr:.0f}, 格均值={cnt.mean():.2f}/{ns}")
    worst = int(np.abs(cnt - exp).max())
    check(worst <= exp + 5 * math.sqrt(ns / 4), "单格最大偏差",
          f"max|cnt-{exp:.0f}|={worst} (5σ≈{5*math.sqrt(ns/4):.1f})")
    # 完整扩散：每个输入 bit 影响所有 128 个输出 bit（cnt 皆非 0 且非 ns）
    full = int(np.sum((cnt > 0) & (cnt < ns)))
    check(full == 128 * 128, "完备性(每输入bit影响全部输出bit)", f"{full}/16384")


def test_key_avalanche(ns=64):
    """T03: 主密钥单 bit 翻转 → 密文雪崩"""
    section("T03 密钥雪崩")
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    P = 0x00112233445566778899AABBCCDDEEFF
    c0 = T.encrypt_block(P, K)
    ds = [(c0 ^ T.encrypt_block(P, K ^ (1 << i))).bit_count() for i in range(256)]
    check(min(ds) > 30, "单 bit 密钥差分无弱位", f"min={min(ds)} max={max(ds)} mean={sum(ds)/256:.2f}/128")


def test_randomness():
    """T04: 密文随机性 4 项统计（简化 NIST SP 800-22）"""
    section("T04 随机性统计（CTR keystream 32 KiB）")
    K = 0xCAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF
    nonce = bytes.fromhex("A1B2C3D4E5F60718293A4B5C")
    ks = T.ctr_apply(K, nonce, b"\x00" * (32 * 1024))
    bits = np.unpackbits(np.frombuffer(ks, dtype=np.uint8))
    n = len(bits)
    p = bits.mean()
    z = (p - 0.5) * math.sqrt(n) * 2
    check(abs(z) < 4, "频率检验", f"P(1)={p:.6f}, z={z:.3f}")
    # 游程检验
    runs = 1 + int(np.sum(bits[1:] != bits[:-1]))
    er = 2 * n * p * (1 - p) + 1
    vr = 2 * n * p * (1 - p) * (1 - 3 * p * (1 - p) + 4 * p * (1 - p))
    # 简化：用 p=0.5 下的理论方差 2n*0.25*(1-0.75+... ) 近似
    sr = math.sqrt(n * 0.5)
    check(abs(runs - er) < 5 * sr, "游程检验", f"runs={runs} 期望≈{er:.0f} 5σ≈{5*sr:.0f}")
    # 块内频数（128-bit 块）
    nb = n // 128
    pb = bits[:nb * 128].reshape(nb, 128).mean(axis=1)
    chi = float(((pb - 0.5) ** 2 / (0.25 / 128)).sum())
    check(chi < nb + 5 * math.sqrt(2 * nb), "块内频数检验", f"χ²={chi:.1f} 块数={nb}")
    # 自相关（移位 1..16）
    ac = [float(np.abs(np.dot(bits[:-k].astype(float) * 2 - 1,
                              bits[k:].astype(float) * 2 - 1)) / (n - k))
          for k in range(1, 17)]
    check(max(ac) < 5 / math.sqrt(n), "自相关检验(移位1..16)", f"max|r|={max(ac):.5f} 5σ≈{5/math.sqrt(n):.5f}")
    # 字节值均匀性卡方
    hist = np.bincount(np.frombuffer(ks, dtype=np.uint8), minlength=256)
    chi2 = float(((hist - len(ks) / 256) ** 2 / (len(ks) / 256)).sum())
    check(chi2 < 255 + 5 * math.sqrt(2 * 255), "字节值均匀性", f"χ²={chi2:.1f} (df=255)")


def test_distinguishers():
    """T05: 满轮多窗口差分 / 线性区分器卡方"""
    section("T05 满轮多窗口区分器")
    K = 0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    NS = 65536
    rng = random.Random(777)
    a = 1 << 120
    outs = []
    for _ in range(NS):
        p = rng.getrandbits(128)
        outs.append(T.encrypt_block(p, K) ^ T.encrypt_block(p ^ a, K))
    # 8 个不同 8-bit 窗口的卡方
    chis = []
    for sh in [0, 8, 16, 24, 32, 64, 96, 120]:
        cnt = np.bincount([(o >> sh) & 0xFF for o in outs], minlength=256)
        chis.append(float(((cnt - NS / 256) ** 2 / (NS / 256)).sum()))
    check(all(c < 310 for c in chis), "差分 8 窗口卡方(>310 显著)",
          f"min={min(chis):.1f} max={max(chis):.1f}")
    # 线性：随机掩码对 (α,β) 的相关
    cors = []
    for _ in range(64):
        al = rng.getrandbits(128) | 1
        be = rng.getrandbits(128) | 1
        s = 0
        for _ in range(512):
            p = rng.getrandbits(128)
            c = T.encrypt_block(p, K)
            s += 1 if ((p & al).bit_count() & 1) == ((c & be).bit_count() & 1) else -1
        cors.append(abs(s) / 512)
    check(max(cors) < 5 / math.sqrt(512), "线性掩码相关抽样(64 组×512)",
          f"max|corr|={max(cors):.4f} 5σ≈{5/math.sqrt(512):.4f}")


def test_integral_high_order():
    """T06: 高阶积分 —— Λ-set 的 XOR 和、bit 级平衡、2 活跃字节采样"""
    section("T06 高阶积分")
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    # v0.11.0：首轮前置 P + 16×16 MDS 使 Λ-set 在 R=1 就全 16 字节平衡，R=2 性质即消失
    outs = [T.encrypt_rounds(v << 120, K, 1) for v in range(256)]
    xors = [0] * 16
    for o in outs:
        b = T.int_to_bytes(o)
        for j in range(16):
            xors[j] ^= b[j]
    check(all(v == 0 for v in xors), "R=1 Λ-set 输出字节 XOR 和全 0",
          f"非零字节数={sum(1 for v in xors if v)}")
    bitcnt = [0] * 128
    for o in outs:
        for j in range(128):
            bitcnt[j] += (o >> j) & 1
    check(all(v == 128 for v in bitcnt), "R=1 Λ-set 128 个输出 bit 全严格平衡",
          f"非 128 的 bit 数={sum(1 for v in bitcnt if v != 128)}")
    # R=2：积分性质应已消失（16×16 MDS 下区分器比旧版提前两轮断）
    outs4 = [T.encrypt_rounds(v << 120, K, 2) for v in range(256)]
    xors4 = [0] * 16
    for o in outs4:
        for j, v in enumerate(T.int_to_bytes(o)):
            xors4[j] ^= v
    check(any(v != 0 for v in xors4), "R=2 积分性质已消失",
          f"仍平衡的字节数={sum(1 for v in xors4 if v == 0)}/16")
    # 2 活跃字节（256 个随机组合），输出字节不应出现全平衡
    rng = random.Random(9)
    outs2 = [T.encrypt_rounds((rng.getrandbits(8) << 120) | (rng.getrandbits(8) << 112), K, 3)
             for _ in range(256)]
    bal2 = 0
    for j in range(16):
        col = [(o >> (8 * (15 - j))) & 0xFF for o in outs2]
        if len(set(col)) == 256:
            bal2 += 1
    check(bal2 == 0, "R=3 双活跃字节采样无伪平衡", f"平衡字节={bal2}/16")


def test_algebraic_anf():
    """T07: SBox 分量函数 ANF 代数次数（Möbius 变换）"""
    section("T07 代数 ANF / 次数")
    def mobius(f):
        a = list(f)
        n = 8
        for i in range(n):
            for m in range(1 << n):
                if m & (1 << i):
                    a[m] ^= a[m ^ (1 << i)]
        return a
    degs = []
    for name, S in [("S0", T.S0), ("S1", T.S1)]:
        d = []
        for k in range(8):
            f = [(S[x] >> k) & 1 for x in range(256)]
            anf = mobius(f)
            deg = max((m.bit_count() for m, v in enumerate(anf) if v), default=0)
            d.append(deg)
        degs += d
        want = 7 if name == "S0" else 3
        check(min(d) == want and max(d) == want, f"{name} 8 个分量代数次数均为 {want}", f"次数={d}")
    check(all(v >= 2 for v in degs), "无仿射/线性分量", f"min={min(degs)} max={max(degs)}")
    check(T.ddt_max(T.S0)==4 and T.lat_max(T.S0)==16, "S0 达 8-bit 最优 DDT/LAT")
    check(T.ddt_max(T.S1)==6 and T.lat_max(T.S1)==32, "S1 独立盒指标（换取非等价的代价）")


def test_active_sboxes():
    """T08: 2 轮活跃 SBox 数下界（宽轨迹实证）"""
    section("T08 活跃 SBox 下界")
    rng = random.Random(31)
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    # 单活跃字节输入差分，统计 2 轮内活跃 SBox 总数（含第 1 轮 1 个）
    mins = 99
    for _ in range(256):
        p = rng.getrandbits(128)
        a = rng.randrange(1, 256) << 120
        st = p ^ T.key_schedule(K, rounds=2)[0]
        active = 0
        # 复刻 2 轮以统计活跃 SBox（不依赖轮密钥差分，差分不受 rk 影响）
        x = T.sub_bytes(st, r=1) ^ T.sub_bytes(st ^ a, r=1)
        active += sum(1 for v in T.int_to_bytes(x) if v)
        x = T.permute(x)
        active += sum(1 for v in T.int_to_bytes(x) if v)
        mins = min(mins, active)
    check(mins >= 17, "2 轮活跃 SBox ≥ 17 (16×16 MDS 分支数下界)", f"实测最小={mins}")


def test_ctr_boundaries():
    """T09: CTR / AEAD 长度与 nonce 边界"""
    section("T09 CTR/AEAD 边界")
    K = RNG.getrandbits(256)
    nonce = bytes.fromhex("00112233445566778899AABB")
    ok = True
    for n in range(0, 34):
        pt = bytes(RNG.getrandbits(8) for _ in range(n))
        sealed = T.seal(K, nonce, pt)
        if len(sealed) != n + 16 or T.open_(K, nonce, sealed) != pt:
            ok = False
            break
    check(ok, "明文长度 0..33 seal/open 往返 + ct||tag 长度")
    pt = b"boundary-test-16b"
    cs = [T.seal(K, bytes.fromhex(f"{i:024X}"), pt)[:len(pt)] for i in range(32)]
    check(len(set(cs)) == 32, "不同 nonce 产生不同密文")
    tags = [T.seal(K, nonce, pt, bytes([v]) * v)[-16:] for v in range(0, 16)]
    check(len(set(tags)) == 16, "aad 长度 0..15 产生不同 tag")
    # CTR 跨块连续性与 ctr_apply 分块调用一致性
    data = bytes(RNG.getrandbits(8) for _ in range(97))
    c1 = T.ctr_apply(K, nonce, data)
    c2 = bytes(a ^ b for a, b in zip(data, b"".join(T._ctr_stream(K, nonce, 7))[:97]))
    check(c1 == c2, "CTR 逐块流与整体一致")


def test_aead_robustness():
    """T10: 失败向量全位翻转 + 畸形输入"""
    section("T10 AEAD 健壮性")
    K = RNG.getrandbits(256)
    nonce = bytes.fromhex("FEEDFACEDEADBEEF01234567")
    pt = b"robustness-vector-32bytes-long!!"
    sealed = T.seal(K, nonce, pt, b"ctx")
    rejects = 0
    for i in range(len(sealed)):
        bad = bytearray(sealed)
        bad[i] ^= 1
        try:
            T.open_(K, nonce, bytes(bad), b"ctx")
        except ValueError:
            rejects += 1
    check(rejects == len(sealed), "sealed 每一位单 bit 翻转全被拒", f"{rejects}/{len(sealed)}")
    shape_ok = True
    for bad in [sealed[:15], sealed[:16], b"", sealed[:-1]]:
        try:
            T.open_(K, nonce, bad, b"ctx")
            shape_ok = False
        except (ValueError, AssertionError):
            pass
    check(shape_ok, "过短 sealed / 仅 tag / 空输入被拒")
    # 错误密钥
    try:
        T.open_(K ^ 1, nonce, sealed, b"ctx")
        wrongkey = False
    except ValueError:
        wrongkey = True
    check(wrongkey, "错误密钥被拒")
    # 确定性
    check(T.seal(K, nonce, pt, b"ctx") == sealed, "seal 确定性（同输入同输出）")


def test_session_nonce():
    """T11: 会话层跨纪元 nonce 唯一性与零化"""
    section("T11 会话层 nonce 历史")
    import twill_session as S
    master = bytes.fromhex("0123456789ABCDEF" * 4)
    s = S.Session(master)
    ns = []
    for e in range(4):
        for _ in range(1600):
            ns.append(s.seal(b"x")[0])
        s.rotate()
    check(len(set(ns)) == 6400, "4 纪元 × 1600 nonce 全局不重复", f"唯一={len(set(ns))}/6400")
    check(s.epoch == 4, "纪元递增")
    s.close()
    check(all(v == 0 for v in s._key), "close() 零化密钥")


def test_c_kat_independent():
    """T12: C 端自校验独立重跑（不依赖 Python 进程）"""
    section("T12 LEGACY C 端独立自检（≤v0.11.2 冻结口径，不与 Python 对拍）")
    if not os.path.exists("./twill"):
        log("  跳过：未找到 ./twill")
        return
    r = subprocess.run(["./twill"], text=True, capture_output=True, timeout=300)
    check(r.returncode == 0 and "总计 0 项失败" in r.stdout, "LEGACY C 端 20 项 KAT + 失败向量 + SHA256 向量",
          r.stdout.strip().splitlines()[-1] if r.stdout else "无输出")
    # 公钥无关：C 端 SHA256 自检向量
    check("SHA256(\"abc\")" in r.stdout and "SHA256(\"abc\")                                  OK" in r.stdout,
          "FIPS 180-4 SHA256 独立向量")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-c", action="store_true")
    args = ap.parse_args()
    if args.no_c:
        global test_c_kat_independent
        test_c_kat_independent = lambda: None   # 跳过 LEGACY C 端自检
    log("=" * 78)
    log("TWILL 扩展测试套件（12 组，v0.11.3 Python-only）")
    log("=" * 78)
    test_python_only_consistency()
    test_sac()
    test_key_avalanche()
    test_randomness()
    test_distinguishers()
    test_integral_high_order()
    test_algebraic_anf()
    test_active_sboxes()
    test_ctr_boundaries()
    test_aead_robustness()
    test_session_nonce()
    test_c_kat_independent()
    log("")
    log("=" * 78)
    log(f"总计 {len(FAILED)} 项失败" + (f": {FAILED}" if FAILED else ""))
    with open(docs("twill_test_report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(LINES) + "\n")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
