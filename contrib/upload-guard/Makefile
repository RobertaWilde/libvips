CC ?= cc
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude -D_POSIX_C_SOURCE=200809L -DUG_REPO_ROOT='"$(REPO_ROOT)"'
LDLIBS += -lpthread

REPO_ROOT := $(abspath $(CURDIR)/../..)
BUILD := build
CORE_OBJECTS := $(BUILD)/sha256.o $(BUILD)/classifier.o $(BUILD)/chain.o $(BUILD)/vault.o
CORE_ARCHIVE := $(BUILD)/libupload_guard.a

.PHONY: all test clean

all: $(CORE_ARCHIVE) $(BUILD)/upload-guard $(BUILD)/test_guard

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(CORE_ARCHIVE): $(CORE_OBJECTS)
	ar rcs $@ $^

$(BUILD)/upload-guard: src/ug_cli.c $(CORE_OBJECTS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/test_guard: tests/test_guard.c $(CORE_OBJECTS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $^ -o $@ $(LDLIBS)

test: all
	$(BUILD)/test_guard

clean:
	rm -rf $(BUILD)
