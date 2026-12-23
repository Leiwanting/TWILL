#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# [LEGACY] 生成器口径冻结于 v0.11.2（C 端不跟进 v0.11.3 Step B）。
# 重跑只会产出 ≤v0.11.2 的 twill_ref.h/twill_kat.h，勿用于新 Python KAT。
# -*- coding: utf-8 -*-
"""
从 twill.py 的常量与 KAT 自动生成 C 端头文件。

换 MDS / SBox / PBox / 织纹 / 轮数 / 轮常数后，跑一次本脚本即可同步：
  twill_ref.h  —— S0/S1/逆表、MDS/MDS_INV、PBOX/PBOX_INV、WEAVE、RC、常量
  twill_kat.h  —— 4 组分组 KAT、CTR keystream/密文、AEAD sealed 期望值

跑法: python twill_gen_headers.py
"""
import twill as T


def arr_u8(name, vals, per_line=16):
    lines = [f"static const uint8_t {name}[{len(vals)}] = {{"]
    for i in range(0, len(vals), per_line):
        chunk = vals[i:i + per_line]
        lines.append("    " + " ".join(f"0x{v:02X}," for v in chunk) + " ")
    lines.append("};")
    return "\n".join(lines)


def arr_u32(name, vals, per_line=8):
    lines = [f"static const uint32_t {name}[{len(vals)}] = {{"]
    for i in range(0, len(vals), per_line):
        chunk = vals[i:i + per_line]
        lines.append("    " + " ".join(f"0x{v:08X}U," for v in chunk) + " ")
    lines.append("};")
    return "\n".join(lines)


def gen_ref():
    parts = ["/* 自动生成：TWILL 参考常量，勿手改 */", "#ifndef TWILL_REF_H",
             "#define TWILL_REF_H", "#include <stdint.h>", ""]
    parts += [arr_u8("S0", T.S0), arr_u8("S1", T.S1),
              arr_u8("S0_INV", T.S0_INV), arr_u8("S1_INV", T.S1_INV)]
    flat = [v for r in T.MDS for v in r]
    flat_inv = [v for r in T.MDS_INV for v in r]
    parts += [arr_u8("MDS", flat), arr_u8("MDS_INV", flat_inv)]
    parts += [arr_u8("PBOX", T.PBOX), arr_u8("PBOX_INV", T.PBOX_INV),
              arr_u8("WEAVE", T.WEAVE)]
    # Step A 折叠融合：正向/逆向系数已含字节 PBox，C 端运行时无独立 PBOX_INV 索引层
    parts += [arr_u8("MDS_FWD", [v for r in T.MDS_FWD for v in r]),
              arr_u8("MDS_BWD", [v for r in T.MDS_BWD for v in r])]
    # SBox 仿射层的 GF(2) 位矩阵：A[k][i] = bit k of COLS[i]（bitsliced 恒时实现用）
    for name, cols in [("AFF0", T.COLS0), ("AFF1", T.COLS1)]:
        parts += [arr_u8(name, [(cols[i] >> k) & 1 for k in range(8) for i in range(8)])]
    rc_flat = [v for row in T.RC for v in row]
    assert len(rc_flat) == 136, f"RC 字数异常: {len(rc_flat)}"
    parts += [arr_u32("RC", rc_flat)]
    parts += ["#define ROUNDS %d" % T.ROUNDS, "#define STIR %d" % T.STIR,
              "#define NONCE_LEN %d" % T.NONCE_LEN, "#define TAG_LEN %d" % T.TAG_LEN,
              "", "#endif"]
    open("twill_ref.h", "w", encoding="utf-8").write("\n".join(parts) + "\n")
    return "twill_ref.h"


def gen_kat():
    KATS = [
        (0, 0),
        (0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
         0x00112233445566778899AABBCCDDEEFF),
        (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
         0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
        (0xCAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF,
         0x13579BDF2468ACE013579BDF2468ACE0),
    ]
    K = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    nonce = bytes.fromhex("00112233445566778899AABB")
    pt = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    aad = b"TWILL-128-aad"
    ks = b"".join(T._ctr_stream(K, nonce, 2))
    ct = T.ctr_apply(K, nonce, pt)
    sealed = T.seal(K, nonce, pt, aad)
    q = lambda xs: ", ".join('"%s"' % v for v in xs)
    lines = [
        "/* 自动生成：KAT 期望值，C 端互操作对拍用 */",
        "#ifndef TWILL_KAT_H", "#define TWILL_KAT_H",
        "#define NKAT 4",
        f'static const char *KAT_K[] = {{{q(f"{k:064X}" for k, _ in KATS)}}};',
        f'static const char *KAT_P[] = {{{q(f"{p:032X}" for _, p in KATS)}}};',
        f'static const char *KAT_C[] = {{{q(f"{T.encrypt_block(p, k):032X}" for k, p in KATS)}}};',
        f'#define KS_EXPECT "{ks.hex().upper()}"',
        f'#define CTRCT_EXPECT "{ct.hex().upper()}"',
        f'#define SEALED_EXPECT "{sealed.hex().upper()}"',
        f'#define PT_EXPECT "{pt.hex().upper()}"',
        "#endif",
    ]
    open("twill_kat.h", "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return "twill_kat.h"


if __name__ == "__main__":
    a, b = gen_ref(), gen_kat()
    print("已生成", a, b)
    print("MDS flat:", [f"0x{v:02X}" for r in T.MDS for v in r])
    print("MDS_INV flat:", [f"0x{v:02X}" for r in T.MDS_INV for v in r])
