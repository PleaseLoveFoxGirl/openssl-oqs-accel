# SPDX-License-Identifier: Apache-2.0
# External: make -C /lib/modules/$(uname -r)/build M=$PWD CONFIG_OOA=m
# Built-in: copy into the kernel tree and set CONFIG_OOA=y.
CONFIG_OOA ?= m
obj-$(CONFIG_OOA) += ooa.o

ooa-y := \
	src/ooa.o src/ooa_selftest.o src/ooa_platform.o \
	src/ooa_fips202.o src/ooa_keccak.o linux/ooa_linux.o \
	src/ooa_mlkem512_compress.o src/ooa_mlkem512_indcpa.o \
	src/ooa_mlkem512_kem.o src/ooa_mlkem512_poly.o \
	src/ooa_mlkem512_poly_k.o src/ooa_mlkem512_sampling.o \
	src/ooa_mlkem512_verify.o \
	src/ooa_mlkem768_compress.o src/ooa_mlkem768_indcpa.o \
	src/ooa_mlkem768_kem.o src/ooa_mlkem768_poly.o \
	src/ooa_mlkem768_poly_k.o src/ooa_mlkem768_sampling.o \
	src/ooa_mlkem768_verify.o \
	src/ooa_mlkem1024_compress.o src/ooa_mlkem1024_indcpa.o \
	src/ooa_mlkem1024_kem.o src/ooa_mlkem1024_poly.o \
	src/ooa_mlkem1024_poly_k.o src/ooa_mlkem1024_sampling.o \
	src/ooa_mlkem1024_verify.o

OOA_XKCP := $(src)/xkcp
ccflags-y += -std=gnu11 -fvisibility=hidden -fno-common
ccflags-y += -DMLK_CONFIG_FILE=\"ooa_mlkem_config.h\"
ccflags-y += -I$(src)/include -I$(src)/src
ccflags-y += -I$(src)/mlkem/512 -I$(src)/mlkem/768 -I$(src)/mlkem/1024
ccflags-y += -I$(OOA_XKCP)
# Kbuild does not add the compiler's own header directory. mlkem-native uses
# <cet.h> when control-flow protection is enabled by the kernel toolchain.
OOA_CC_INCLUDE := $(shell $(CC) -print-file-name=include)
ifneq ($(wildcard $(OOA_CC_INCLUDE)/cet.h),)
ccflags-y += -isystem "$(OOA_CC_INCLUDE)"
endif
