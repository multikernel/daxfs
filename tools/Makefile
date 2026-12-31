# SPDX-License-Identifier: GPL-2.0

CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
CFLAGS += -I../include

TARGETS = mkdaxfs daxfs-inspect

HEADERS = ../include/daxfs_format.h ../include/daxfs_version.h

all: $(TARGETS)

mkdaxfs: mkdaxfs.c $(HEADERS)
	$(CC) $(CFLAGS) -o $@ $<

daxfs-inspect: daxfs-inspect.c $(HEADERS)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGETS)

install: $(TARGETS)
	install -m 755 $(TARGETS) /usr/local/bin/

.PHONY: all clean install
