CC      ?= x86_64-w64-mingw32-gcc
CFLAGS  ?= -O2 -Wall -Wextra

ifeq ($(origin CC),default)
CC := x86_64-w64-mingw32-gcc
endif

NOCRT := -fno-builtin -fno-stack-protector -DLOADER_NO_CRT -nostdlib
STRIP := -s

all: looder.exe

looder.exe: looder.c
	$(CC) $(CFLAGS) $(STRIP) $(NOCRT) -e mainCRTStartup -o $@ $<

crt: looder.c
	$(CC) $(CFLAGS) $(STRIP) -o looder_crt.exe $<

trace: looder.c
	$(CC) $(CFLAGS) $(STRIP) -DLOADER_TRACE -o looder_trace.exe $<

clean:
	rm -f looder.exe looder_crt.exe looder_trace.exe
