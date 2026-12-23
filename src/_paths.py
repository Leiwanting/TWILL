#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""发布包路径解析：源码在 Code/，文档/报告在 Docs/。
不依赖当前工作目录；脚本一律用 docs("文件名") 取报告路径。"""
import os
ROOT = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(os.path.dirname(ROOT), "Docs")
if not os.path.isdir(DOCS):      # 工作区扁平布局回退（源码与报告同目录）
    DOCS = ROOT
def docs(name):
    return os.path.join(DOCS, name)
