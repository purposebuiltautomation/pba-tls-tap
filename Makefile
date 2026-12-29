GCC ?= gcc
CLANG ?= clang
PYTHON ?= python3

CFLAGS_STRICT = -std=c23 -O2 -fPIE -fstack-clash-protection -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wformat=2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Iinclude -Isrc
LDFLAGS_HARDENED = -pie -Wl,-z,relro,-z,now,-z,noexecstack
LDFLAGS_STATIC_PIE = -static-pie -Wl,-z,relro,-z,now,-z,noexecstack

LIB_SRCS = \
	src/sha256.c \
	src/pqc_classifier.c \
	src/wire_parser.c \
	src/tls_parser.c \
	src/session_table.c \
	src/pcap_reader.c \
	src/live_capture.c \
	src/atomic_io.c \
	src/output_json.c \
	src/output_cbom.c \
	src/output_html.c \
	src/output_summary.c

FUZZ_SRCS = \
	src/sha256.c \
	src/pqc_classifier.c \
	src/wire_parser.c \
	src/tls_parser.c \
	src/session_table.c \
	src/pcap_reader.c

HEADERS = include/pba_tls_tap.h src/slice.h src/sort_obs.h

BUILD_DIR = build
BIN = $(BUILD_DIR)/pba-tls-tap
BIN_CLANG = $(BUILD_DIR)/pba-tls-tap-clang
TEST_GCC = $(BUILD_DIR)/test_tls_tap_gcc
TEST_CLANG = $(BUILD_DIR)/test_tls_tap_clang
FUZZ_BIN = $(BUILD_DIR)/fuzz_tls_tap
FUZZ_RUNS ?= 120000

.PHONY: all gcc clang static-pie fixtures test test-sanitizers verify fuzz clean

all: $(BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN): $(LIB_SRCS) src/main.c $(HEADERS) | $(BUILD_DIR)
	$(GCC) $(CFLAGS_STRICT) $(LIB_SRCS) src/main.c -o $(BIN) $(LDFLAGS_HARDENED)

static-pie: $(LIB_SRCS) src/main.c $(HEADERS) | $(BUILD_DIR)
	$(GCC) $(CFLAGS_STRICT) $(LIB_SRCS) src/main.c -o $(BIN) $(LDFLAGS_STATIC_PIE)

clang: $(LIB_SRCS) src/main.c $(HEADERS) | $(BUILD_DIR)
	$(CLANG) $(CFLAGS_STRICT) $(LIB_SRCS) src/main.c -o $(BIN_CLANG) $(LDFLAGS_HARDENED)

fixtures: | $(BUILD_DIR)
	$(PYTHON) tests/gen_fixtures.py $(BUILD_DIR)/fixtures

test: all clang fixtures
	$(GCC) $(CFLAGS_STRICT) $(LIB_SRCS) tests/test_tls_tap.c -o $(TEST_GCC) $(LDFLAGS_HARDENED)
	$(TEST_GCC) $(BUILD_DIR)/fixtures
	$(CLANG) $(CFLAGS_STRICT) $(LIB_SRCS) tests/test_tls_tap.c -o $(TEST_CLANG) $(LDFLAGS_HARDENED)
	$(TEST_CLANG) $(BUILD_DIR)/fixtures

test-sanitizers: fixtures | $(BUILD_DIR)
	@echo "[sanitizers] Building and running Clang C23 ASan+UBSan suite..."
	$(CLANG) $(CFLAGS_STRICT) -g -fno-omit-frame-pointer -fsanitize=address,undefined $(LIB_SRCS) tests/test_tls_tap.c -o $(BUILD_DIR)/test_tls_tap_clang_san $(LDFLAGS_HARDENED)
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 $(BUILD_DIR)/test_tls_tap_clang_san $(BUILD_DIR)/fixtures
	@echo "[sanitizers] Building and running GCC C23 sanitizer suite..."
	@if $(GCC) $(CFLAGS_STRICT) -g -fno-omit-frame-pointer -fsanitize=address,undefined $(LIB_SRCS) tests/test_tls_tap.c -o $(BUILD_DIR)/test_tls_tap_gcc_san $(LDFLAGS_HARDENED) 2>/dev/null; then \
		echo "[sanitizers] GCC ASan+UBSan runtime available; executing..."; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 $(BUILD_DIR)/test_tls_tap_gcc_san $(BUILD_DIR)/fixtures; \
	else \
		echo "[sanitizers] Host GCC libasan/libubsan DSO not installed; running GCC trap-mode UBSan (-fsanitize=undefined -fsanitize-trap=undefined) + hardened O2 suite..."; \
		$(GCC) $(CFLAGS_STRICT) -g -fno-omit-frame-pointer -fsanitize=undefined -fsanitize-trap=undefined $(LIB_SRCS) tests/test_tls_tap.c -o $(BUILD_DIR)/test_tls_tap_gcc_ubsan_trap $(LDFLAGS_HARDENED); \
		$(BUILD_DIR)/test_tls_tap_gcc_ubsan_trap $(BUILD_DIR)/fixtures; \
	fi

verify: test test-sanitizers
	$(PYTHON) tests/verify_e2e.py

fuzz: fixtures | $(BUILD_DIR)
	mkdir -p $(BUILD_DIR)/fuzz_corpus
	cp -f $(BUILD_DIR)/fixtures/*.pcap $(BUILD_DIR)/fixtures/*.pcapng $(BUILD_DIR)/fuzz_corpus/
	$(CLANG) -std=c23 -O2 -g -fPIE -fstack-clash-protection -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wformat=2 -Iinclude -Isrc -fsanitize=fuzzer,address,undefined $(FUZZ_SRCS) fuzz/fuzz_tls_tap.c -o $(FUZZ_BIN)
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 $(FUZZ_BIN) -runs=$(FUZZ_RUNS) -max_len=8192 $(BUILD_DIR)/fuzz_corpus

clean:
	rm -rf $(BUILD_DIR)
