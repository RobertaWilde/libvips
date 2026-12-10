# Standalone build for the secondary encoding detector.
# The component itself is C11 + libc only; pthread is only used by the
# concurrency stress binary.

CC ?= gcc
AR ?= ar

COMPONENT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
REPO_ROOT := $(abspath $(COMPONENT_DIR)/../..)
INC := -I$(COMPONENT_DIR)/include

# Override BUILD to get separate object directories (e.g. build-asan).
BUILD ?= $(COMPONENT_DIR)/build

WARN_FLAGS ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wformat=2 \
              -Wstrict-prototypes -Wmissing-prototypes -Wpedantic
OPT_FLAGS ?= -O2 -g
SAN_FLAGS ?=

CFLAGS_ALL := $(WARN_FLAGS) $(OPT_FLAGS) $(SAN_FLAGS)

LIB_OBJ := $(BUILD)/secdetect.o
LIB_A := $(BUILD)/libsecdetect.a
LIB_SO := $(BUILD)/libsecdetect.so
CLI_BIN := $(BUILD)/secdetect
UNIT_BIN := $(BUILD)/secdetect_test
THREAD_BIN := $(BUILD)/secdetect_threads
BENCH_BIN := $(BUILD)/bench_secdetect
BASELINE_OBJ := $(BUILD)/outer_baseline.o
EXAMPLE_BIN := $(BUILD)/upload_gate

PYTHON ?= python3

.PHONY: all check test unit threads bench bench-vips e2e asan tsan clean help

all: $(LIB_A) $(LIB_SO) $(CLI_BIN) $(UNIT_BIN) $(THREAD_BIN) \
     $(BENCH_BIN) $(EXAMPLE_BIN)

$(BUILD):
	mkdir -p $(BUILD)

$(LIB_OBJ): $(COMPONENT_DIR)/src/secdetect.c $(COMPONENT_DIR)/include/secdetect.h | $(BUILD)
	$(CC) $(CFLAGS_ALL) -fPIC $(INC) -c $< -o $@

$(LIB_A): $(LIB_OBJ)
	$(AR) rcs $@ $^

$(LIB_SO): $(LIB_OBJ)
	$(CC) -shared -fPIC -DSECDETECT_EXPORT $(CFLAGS_ALL) $(INC) \
	    $(COMPONENT_DIR)/src/secdetect.c -o $@ -lm

$(CLI_BIN): $(COMPONENT_DIR)/src/secdetect_cli.c $(LIB_OBJ) \
    $(COMPONENT_DIR)/include/secdetect.h
	$(CC) $(CFLAGS_ALL) $(INC) $< $(LIB_OBJ) -o $@

$(UNIT_BIN): $(COMPONENT_DIR)/tests/secdetect_test.c $(LIB_OBJ) \
    $(COMPONENT_DIR)/include/secdetect.h
	$(CC) $(CFLAGS_ALL) $(INC) $< $(LIB_OBJ) -o $@

$(THREAD_BIN): $(COMPONENT_DIR)/tests/thread_stress.c $(LIB_OBJ) \
    $(COMPONENT_DIR)/include/secdetect.h
	$(CC) $(CFLAGS_ALL) $(INC) $< $(LIB_OBJ) -lpthread -o $@

$(BASELINE_OBJ): $(COMPONENT_DIR)/tests/outer_baseline.c \
    $(COMPONENT_DIR)/include/secdetect.h | $(BUILD)
	$(CC) $(CFLAGS_ALL) $(INC) -c $< -o $@

$(BENCH_BIN): $(COMPONENT_DIR)/tests/bench_secdetect.c $(LIB_OBJ) \
    $(BASELINE_OBJ) $(COMPONENT_DIR)/include/secdetect.h
	$(CC) $(CFLAGS_ALL) $(INC) $< $(BASELINE_OBJ) $(LIB_OBJ) -o $@

$(EXAMPLE_BIN): $(COMPONENT_DIR)/examples/upload_gate.c $(LIB_OBJ) \
    $(COMPONENT_DIR)/include/secdetect.h
	$(CC) $(CFLAGS_ALL) $(INC) $< $(LIB_OBJ) -o $@

unit: $(UNIT_BIN)
	$(UNIT_BIN)

threads: $(THREAD_BIN)
	$(THREAD_BIN)

bench: $(BENCH_BIN)
	@echo "== lean outer-only microbenchmark (diagnostic; the SLA gate is make bench-vips)"
	$(BENCH_BIN)

# Authoritative overhead gate against the real libvips detector.
# Requires a configured libvips build in ../../build-vips (see
# tests/bench_vs_libvips.sh); pass extra args via BENCH_VIPS_ARGS.
bench-vips:
	tests/bench_vs_libvips.sh "" $(BENCH_VIPS_ARGS)

e2e: $(CLI_BIN) $(LIB_SO)
	$(PYTHON) $(COMPONENT_DIR)/tests/e2e_check.py --bin-dir $(BUILD)

check: all unit threads e2e
	@echo "== secdetect: all checks passed =="
	@if [ -f "$(REPO_ROOT)/build-vips/libvips/libvips.so.42.21.1" ]; then \
	    $(MAKE) bench-vips; \
	else \
	    echo "== libvips SLA benchmark skipped (build ../../build-vips to enable: make bench-vips)"; \
	fi

# AddressSanitizer + UndefinedBehaviorSanitizer run of the C unit and
# concurrency binaries (the CLI/Python e2e suite runs against the normal
# build via `make check`).
asan:
	$(MAKE) unit BUILD=$(COMPONENT_DIR)/build-asan \
	    OPT_FLAGS="-O1 -g" \
	    SAN_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
	$(MAKE) threads BUILD=$(COMPONENT_DIR)/build-asan \
	    OPT_FLAGS="-O1 -g" \
	    SAN_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"

# ThreadSanitizer run of the race stress and unit binary.
tsan:
	$(MAKE) unit BUILD=$(COMPONENT_DIR)/build-tsan \
	    OPT_FLAGS="-O1 -g" \
	    SAN_FLAGS="-fsanitize=thread -fno-omit-frame-pointer"
	$(MAKE) threads BUILD=$(COMPONENT_DIR)/build-tsan \
	    OPT_FLAGS="-O1 -g" \
	    SAN_FLAGS="-fsanitize=thread -fno-omit-frame-pointer"

clean:
	rm -rf $(BUILD) $(COMPONENT_DIR)/build-asan \
	       $(COMPONENT_DIR)/build-tsan $(COMPONENT_DIR)/.fixtures

help:
	@echo "Targets: all check unit threads bench e2e asan tsan clean"
