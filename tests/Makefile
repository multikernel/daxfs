# SPDX-License-Identifier: GPL-2.0

CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -g

TESTS = test_mmap test_rename test_readdir test_large_dir test_short_write \
	test_corrupt test_splice test_revalidate

all: $(TESTS)

test_mmap: test_mmap.c
	$(CC) $(CFLAGS) -o $@ $<

test_rename: test_rename.c
	$(CC) $(CFLAGS) -o $@ $<

test_readdir: test_readdir.c
	$(CC) $(CFLAGS) -o $@ $<

test_large_dir: test_large_dir.c
	$(CC) $(CFLAGS) -o $@ $<

test_short_write: test_short_write.c
	$(CC) $(CFLAGS) -o $@ $<

test_corrupt: test_corrupt.c ../include/daxfs_format.h
	$(CC) $(CFLAGS) -o $@ $<

test_splice: test_splice.c
	$(CC) $(CFLAGS) -o $@ $<

test_revalidate: test_revalidate.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TESTS)

# Run mmap tests (requires DAXFS mounted at /mnt/daxfs or specify MOUNTPOINT)
MOUNTPOINT ?= /mnt/daxfs

test-mmap: $(TESTS)
	@echo "Running mmap tests on $(MOUNTPOINT)..."
	@./test_mmap $(MOUNTPOINT)

# Run full test suite (requires root, DMA heap)
test: $(TESTS)
	@echo "Running overlay & pcache tests (requires root)..."
	@sudo ./test_overlay.sh -v

.PHONY: all clean test test-mmap
