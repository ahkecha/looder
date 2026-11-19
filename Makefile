CC_WIN  ?= x86_64-w64-mingw32-gcc
CC_HOST ?= cc

CFLAGS_WIN  := -O2 -Wall -Wextra -Werror \
               -fno-builtin -fno-stack-protector \
               -DLOADER_NO_CRT -nostdlib
CFLAGS_DBG  := -O0 -g -Wall -Wextra -Werror \
               -fno-builtin -fno-stack-protector \
               -DLOADER_NO_CRT -nostdlib
CFLAGS_HOST := -O2 -Wall -Wextra -Werror -DTEST_BUILD

WIN_SRCS  := src/main.c src/pe.c src/syscall.c src/cmdline.c
TEST_SRCS := tests/run_tests.c tests/test_pe.c tests/test_cmdline.c \
             src/pe.c src/cmdline.c

.PHONY: all debug test clean

all: looder.exe

looder.exe: $(WIN_SRCS)
	@if ! command -v $(CC_WIN) >/dev/null 2>&1; then \
	    echo "$(CC_WIN) not found — Windows cross-compilation unavailable on this host."; \
	    echo "Install mingw-w64: https://www.mingw-w64.org/"; \
	    exit 1; \
	fi
	$(CC_WIN) $(CFLAGS_WIN) -Isrc -e mainCRTStartup -o $@ $(WIN_SRCS)

debug: $(WIN_SRCS)
	@if ! command -v $(CC_WIN) >/dev/null 2>&1; then \
	    echo "$(CC_WIN) not found."; exit 1; \
	fi
	$(CC_WIN) $(CFLAGS_DBG) -Isrc -e mainCRTStartup -o looder_debug.exe $(WIN_SRCS)

test: $(TEST_SRCS)
	$(CC_HOST) $(CFLAGS_HOST) -Isrc -o tests/run_tests $(TEST_SRCS)
	./tests/run_tests

clean:
	rm -f looder.exe looder_debug.exe tests/run_tests
