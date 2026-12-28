# SPDX-License-Identifier: GPL-2.0+
# Copyright 2026 Panasonic Automotive Systems Co., Ltd.
# Author: Manos Pitsidianakis <manos.pitsidianakis@linaro.org>

KDIR ?= /lib/modules/`uname -r`/build

default:
	$(MAKE) -C $(KDIR) M=$$PWD CFLAGS_MODULE=-g
clean:
	rm -f Module.symvers
	rm -f modules.order
	rm -f *.ko
	rm -f *.mod
	rm -f *.mod.c
	rm -f *.mod.o
	rm -f *.o .*.o
	rm -f *.cmd .*.cmd
	rm -if *.tmp

fmt:
	clang-format -i $$(git ls-files *.c *.h)

lint:
	clang-tidy-19 -checks='-*,linuxkernel-*' --warnings-as-errors='*' $$(git ls-files *.c *.h)
