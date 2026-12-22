# TWILL v0.11.3：默认构建 LEGACY C 端（冻结于 v0.11.2，仅 Python 实现 Step B）
# make check 只验证 LEGACY C 端自检，不代表与 Python 端 KAT 一致
# [LEGACY] twill_ct / twill_ttable / twill_simd 仅对 ≤v10.5 有效，见 `make legacy`
CC      ?= gcc
CFLAGS  ?= -O3 -march=native -funroll-loops -Wall -Wextra
TARGET   = twill

all: $(TARGET)

$(TARGET): twill.c twill_ref.h twill_kat.h
	$(CC) $(CFLAGS) -o $@ twill.c

check: all
	./$(TARGET)

# 历史实现基准（v0.11.0 结构下 KAT 不再兼容，仅供复现旧版结论）
legacy: twill_ct twill_ttable twill_simd

twill_ct: twill_ct.c twill_ref.h
	$(CC) $(CFLAGS) -o $@ twill_ct.c -lm

twill_ttable: twill_ttable.c twill_ref.h
	$(CC) $(CFLAGS) -o $@ twill_ttable.c

twill_simd: twill_simd.c twill_ref.h twill_kat.h
	$(CC) $(CFLAGS) -o $@ twill_simd.c

clean:
	rm -f $(TARGET) twill_ct twill_ttable twill_simd

.PHONY: all check legacy clean
