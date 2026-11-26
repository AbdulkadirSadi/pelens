# =============================================================================
# pelens Makefile — builds natively on Linux/macOS and Windows (MinGW)
# =============================================================================

CC      ?= gcc
CFLAGS  := -Wall -Wextra -O2 -std=c11

ifeq ($(OS), Windows_NT)
    TARGET  := pelens.exe
    LDFLAGS := -lbcrypt
else
    TARGET  := pelens
    LDFLAGS := -lm
endif

.PHONY: all clean

all: $(TARGET)

$(TARGET): pelens.c pelens_compat.h
	$(CC) $(CFLAGS) -o $@ pelens.c $(LDFLAGS)

clean:
	rm -f pelens pelens.exe pelens_report.json
