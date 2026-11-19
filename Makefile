CC      ?= x86_64-w64-mingw32-gcc
CFLAGS  ?= -O2 -Wall -Wextra

ifeq ($(origin CC),default)
CC := x86_64-w64-mingw32-gcc
endif

NOCRT := -fno-builtin -fno-stack-protector -DLOADER_NO_CRT -nostdlib
STRIP := -s

SRC := src/looder.c
HDR := src/names_enc.h

all: looder.exe

# names_enc.h is regenerated on every build so each binary has distinct
# kEnc_* byte sequences — Yara rules on the encoded API names break.
# To rotate constants without rebuilding the binary: make src/names_enc.h
$(HDR): src/encgen.py
	python3 src/encgen.py > $(HDR)

looder.exe: $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(STRIP) $(NOCRT) -e mainCRTStartup -o $@ $(SRC)

crt: $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(STRIP) -o looder_crt.exe $(SRC)

trace: $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(STRIP) -DLOADER_TRACE -o looder_trace.exe $(SRC)

clean:
	rm -f looder.exe looder_crt.exe looder_trace.exe $(HDR)
