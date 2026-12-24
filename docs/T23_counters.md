# T23 #SAT 计数器横向对比（v0.13.0.0，aarch64 本地）

目标：给 R=3 线性 hull（8313 变量 / 106,419 子句）找一个能算得动的精确计数器。

| 工具 | 安装 | R=2 (8 变量) | R=3 (8313 变量) |
|---|---|---|---|
| pyganak (Ganak) | pip ✅ | 239（0.0s） | 超时 900s |
| pyapproxmc (ApproxMC) | pip ✅ | 60×2²=240 | 258s → 51×2¹²⁷ ≈ 2^132.7 |
| sharpSAT-TD | 源码编译 ✅（去 -msse4.1/-mpclmul，补 sse2neon.h） | 239（0.0s） | 超时 600s |
| sharpSAT (原版) | 编译失败（gcc13 narrowing） | — | — |
| d4 | 编译失败（patoh libpatoh.a 为 x86 静态库） | — | — |
| pysdd / dd (BDD/SDD) | pip ✅（未用于计数） | — | — |

结论：能跑起来的最强精确计数器（Ganak、SharpSAT-TD）在 R=3 上也超时；
R=16 全空间带符号和（2048 变量）仍不可行。此缺口维持 open。
