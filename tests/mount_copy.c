// SPDX-License-Identifier: GPL-2.0
/*
 * Mount a copy of the region of a daxfs mount, as it is right now.
 *
 * Usage: mount_copy HEAP MOUNTPOINT TARGET [OPTION[=VALUE]]...
 */
#include <sys/mman.h>

#include "peer.h"

static void *map(int fd, size_t size, int prot)
{
	void *mem = mmap(NULL, size, prot, MAP_SHARED, fd, 0);

	if (mem == MAP_FAILED)
		die("mmap");
	return mem;
}

int main(int argc, char **argv)
{
	int dir, from, to;
	off_t size;

	if (argc < 4) {
		fprintf(stderr, "Usage: %s HEAP MOUNTPOINT TARGET [OPTION[=VALUE]]...\n",
			argv[0]);
		return 2;
	}
	dir = open(argv[2], O_RDONLY | O_DIRECTORY);
	from = dir < 0 ? -1 : ioctl(dir, DAXFS_IOC_GET_DMABUF);
	if (from < 0)
		die(argv[2]);
	size = lseek(from, 0, SEEK_END);
	if (size <= 0)
		die("lseek");

	to = heap_alloc(argv[1], size);
	memcpy(map(to, size, PROT_READ | PROT_WRITE),
	       map(from, size, PROT_READ), size);
	if (mount_region(to, argv[3], argv + 4, argc - 4))
		die("fsconfig(create)");
	return 0;
}
