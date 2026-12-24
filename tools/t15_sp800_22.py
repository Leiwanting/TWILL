#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""T15 SP 800-22 Rev1a 全套 15 项（1,100,800 bit CTR keystream）

依赖外部实现：dj-on-github/sp800_22_tests（GPLv3，仅作评测工具，未并入仓库代码）。
本脚本只负责用 TWILL 生成比特流并写出；评测运行方式：
    python3 sp800_22_tests.py twill_1.1mbits.bin
本次结果见 docs/t15_sp800_22.txt（15/15 PASS）。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import twill as T

K0 = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
data = b"".join(T._ctr_stream(K0, bytes.fromhex("00112233445566778899AABB"), 8600))[:137600]
open(sys.argv[1] if len(sys.argv) > 1 else "twill_1.1mbits.bin", "wb").write(data)
print(len(data) * 8, "bits")
