# SPDX-License-Identifier: GPL-2.0

CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -g

TESTS = mount_peer mount_copy test_mmap test_rename test_readdir test_large_dir \
	test_short_write test_corrupt test_splice test_revalidate test_peers \
	test_evict

all: $(TESTS)

%: %.c peer.h ../include/daxfs_format.h
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TESTS)

# Run full test suite (requires root, DMA heap)
test: $(TESTS)
	@sudo ./test_daxfs.sh -v

.PHONY: all clean test
