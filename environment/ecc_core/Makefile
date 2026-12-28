# SPDX-License-Identifier: MIT
CC ?= gcc
AR ?= ar
CLANG_FORMAT ?= clang-format
CLANG_TIDY ?= clang-tidy

CSTD := -std=c11
WARN := -Wall -Wextra -Werror -Wshadow -Wformat=2
DEFS := -DECC_BUILD_SEED=422713ULL
INCS := -Iinclude

BASE_CFLAGS := $(CSTD) $(WARN) $(DEFS) $(INCS) -O2 -g
ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer

ifeq ($(ASAN),1)
CFLAGS := $(BASE_CFLAGS) $(ASAN_FLAGS)
LDFLAGS := $(ASAN_FLAGS)
BUILD_DIR := build/asan
else ifeq ($(ANALYZER),1)
CFLAGS := $(BASE_CFLAGS) -fanalyzer
LDFLAGS :=
BUILD_DIR := build/analyzer
else
CFLAGS := $(BASE_CFLAGS)
LDFLAGS :=
BUILD_DIR := build/release
endif

CORE_SRCS := \
	src/sha256.c \
	src/sha512.c \
	src/fe25519.c \
	src/sc25519.c \
	src/x25519.c \
	src/ed25519.c \
	src/p256_math.c \
	src/ecdsa_p256.c

CORE_HDRS := include/ecc_core.h include/ecc_internal.h
CORE_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))
LIBECC := $(BUILD_DIR)/libecc_core.a
SMOKE_BIN := $(BUILD_DIR)/test_smoke

.PHONY: all lib smoke analyzer format-check tidy clean

all: lib smoke

lib: $(LIBECC)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c $(CORE_HDRS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIBECC): $(CORE_OBJS)
	$(AR) rcs $@ $^

$(SMOKE_BIN): test_smoke.c $(LIBECC)
	$(CC) $(CFLAGS) test_smoke.c $(LIBECC) -o $@ $(LDFLAGS)

smoke: $(SMOKE_BIN)
	./$(SMOKE_BIN)

analyzer:
	$(MAKE) ANALYZER=1 lib

format-check:
	$(CLANG_FORMAT) --dry-run --Werror $(CORE_SRCS) $(CORE_HDRS) test_smoke.c

tidy:
	$(CLANG_TIDY) $(CORE_SRCS) -- $(CSTD) $(DEFS) $(INCS)

clean:
	rm -rf build
