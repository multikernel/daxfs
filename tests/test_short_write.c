// SPDX-License-Identifier: GPL-2.0
/*
 * Check that a write that fails halfway leaves the rest of the page alone.
 *
 * Usage: test_short_write FILE
 *
 * The first page of FILE must not have been written to since the region
 * was made. The write covers all of it, but only the first bytes of the buffer
 * can be read.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define READABLE	100

static void die(const char *what)
{
	perror(what);
	exit(2);
}

int main(int argc, char **argv)
{
	size_t size = sysconf(_SC_PAGESIZE), i, wrong = 0;
	char *old = malloc(size), *new = malloc(size), *buf;
	ssize_t ret;
	int fd;

	if (argc != 2 || !old || !new) {
		fprintf(stderr, "Usage: %s FILE\n", argv[0]);
		return 2;
	}
	fd = open(argv[1], O_RDWR);
	if (fd < 0 || pread(fd, old, size, 0) != (ssize_t)size)
		die(argv[1]);

	buf = mmap(NULL, 2 * size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED || mprotect(buf + size, size, PROT_NONE))
		die("mmap");
	memset(buf, 'N', size);

	ret = pwrite(fd, buf + size - READABLE, size, 0);
	if (ret > READABLE) {
		printf("wrote %zd bytes, only %d can be read\n", ret, READABLE);
		return 1;
	}

	if (pread(fd, new, size, 0) != (ssize_t)size)
		die(argv[1]);
	for (i = READABLE; i < size; i++)
		wrong += new[i] != old[i];

	printf("write returned %zd, %zu bytes after it changed\n", ret, wrong);
	return wrong != 0;
}
