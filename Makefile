CC_WIN  ?= x86_64-w64-mingw32-gcc
CC_HOST ?= cc

CFLAGS_WIN   := -O2 -Wall -Wextra -Werror \
                -fno-builtin -fno-stack-protector \
                -DLOADER_NO_CRT -nostdlib
CFLAGS_TRACE := -O2 -Wall -Wextra -Werror -DLOADER_TRACE
CFLAGS_DBG   := -O0 -g -Wall -Wextra -Werror \
                -fno-builtin -fno-stack-protector \
                -DLOADER_NO_CRT -nostdlib
CFLAGS_HOST  := -O2 -Wall -Wextra -Werror -DTEST_BUILD

WIN_SRCS  := src/looder.c src/pe.c src/gate.c src/cmdline.c src/payload.c
TEST_SRCS := tests/run_tests.c tests/test_pe.c tests/test_cmdline.c \
             tests/test_gate.c tests/test_pe_map.c \
             src/pe.c src/cmdline.c src/gate.c tools/pe_map.c

.PHONY: all debug trace test test-validator check gate_dump fuzz-map clean demo names_enc.h

all: looder.exe

# names_enc.h is regenerated on every build so each binary has distinct
# kEnc_* byte sequences — Yara rules on the encoded API names break.
# To rotate without a full rebuild: python3 src/encgen.py > src/names_enc.h
looder.exe: $(WIN_SRCS)
	@if ! command -v $(CC_WIN) >/dev/null 2>&1; then \
	    echo "$(CC_WIN) not found — Windows cross-compilation unavailable on this host."; \
	    echo "Install mingw-w64: https://www.mingw-w64.org/"; \
	    exit 1; \
	fi
	python3 src/encgen.py > src/names_enc.h
	$(CC_WIN) $(CFLAGS_WIN) -Isrc -e mainCRTStartup -o $@ $(WIN_SRCS)

debug: $(WIN_SRCS)
	@if ! command -v $(CC_WIN) >/dev/null 2>&1; then \
	    echo "$(CC_WIN) not found."; exit 1; \
	fi
	python3 src/encgen.py > src/names_enc.h
	$(CC_WIN) $(CFLAGS_DBG) -Isrc -e mainCRTStartup -o looder_debug.exe $(WIN_SRCS)

trace: $(WIN_SRCS)
	@if ! command -v $(CC_WIN) >/dev/null 2>&1; then \
	    echo "$(CC_WIN) not found."; exit 1; \
	fi
	python3 src/encgen.py > src/names_enc.h
	$(CC_WIN) $(CFLAGS_TRACE) -Isrc -o looder_trace.exe $(WIN_SRCS)

demo:
	python3 tools/make_demo.py
	$(MAKE) all

test: $(TEST_SRCS)
	$(CC_HOST) $(CFLAGS_HOST) -Isrc -Itools -o tests/run_tests $(TEST_SRCS)
	./tests/run_tests

# End-to-end validator test: builds synthetic raw/mapped PE images, corrupts a
# stub immediate, and checks that tools/validate_corpus.py detects it.
# Requires Python 3 and pefile.
test-validator: gate_dump
	python3 tests/test_validator.py

check: test test-validator

# Sanitizer fuzz harness for the host PE mapper.  FUZZ_INPUT defaults to the
# validated 26100 image; any raw PE or mapped image can be supplied.
FUZZ_INPUT ?= tools/corpus/ntdll_26100.dll
fuzz-map:
	$(CC_HOST) -O1 -g -Wall -Wextra -Werror -DTEST_BUILD \
	    -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -Itools \
	    -o /tmp/fuzz_pe_map tests/fuzz_pe_map.c tools/pe_map.c src/gate.c src/pe.c
	ASAN_OPTIONS=detect_leaks=1 /tmp/fuzz_pe_map $(FUZZ_INPUT)

gate_dump: tools/gate_dump.c tools/pe_map.c tools/sha256.c src/gate.c src/pe.c
	$(CC_HOST) $(CFLAGS_HOST) -Isrc -Itools -o tools/gate_dump \
	    tools/gate_dump.c tools/pe_map.c tools/sha256.c src/gate.c src/pe.c

clean:
	rm -f looder.exe looder_debug.exe looder_trace.exe tests/run_tests tools/gate_dump src/names_enc.h

