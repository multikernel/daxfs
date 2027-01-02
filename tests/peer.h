/* SPDX-License-Identifier: GPL-2.0 */
/* Mount the region of a mounted daxfs again, like another kernel would */
#ifndef _TESTS_PEER_H
#define _TESTS_PEER_H

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../include/daxfs_format.h"

/* From linux/mount.h, which clashes with sys/mount.h */
#define CMD_SET_FLAG		0
#define CMD_SET_STRING		1
#define CMD_SET_FD		5
#define CMD_CREATE		6
#define MOVE_FROM_EMPTY_PATH	0x4

static void die(const char *what)
{
	perror(what);
	exit(2);
}

struct dma_heap_allocation_data {
	uint64_t len;
	uint32_t fd;
	uint32_t fd_flags;
	uint64_t heap_flags;
};
#define DMA_HEAP_IOC_MAGIC	'H'
#define DMA_HEAP_IOCTL_ALLOC	_IOWR(DMA_HEAP_IOC_MAGIC, 0x0, \
				      struct dma_heap_allocation_data)

/* Returns a dma-buf of @size bytes */
static inline int heap_alloc(const char *heap, size_t size)
{
	struct dma_heap_allocation_data alloc = {
		.len = size,
		.fd_flags = O_RDWR | O_CLOEXEC,
	};
	int fd = open(heap, O_RDWR);

	if (fd < 0 || ioctl(fd, DMA_HEAP_IOCTL_ALLOC, &alloc) < 0)
		die(heap);
	close(fd);
	return alloc.fd;
}

/* Each option is "name" or "name=value". Takes over @dmabuf. */
static inline int mount_region(int dmabuf, const char *target,
			       char *const *options, int count)
{
	int fs = syscall(__NR_fsopen, "daxfs", 0), m, i;

	if (fs < 0)
		die("fsopen");
	if (syscall(__NR_fsconfig, fs, CMD_SET_FD, "dmabuf", NULL, dmabuf))
		die("fsconfig(dmabuf)");
	for (i = 0; i < count; i++) {
		char *name = strdup(options[i]), *value = strchr(name, '=');

		if (value)
			*value++ = '\0';
		if (syscall(__NR_fsconfig, fs,
			    value ? CMD_SET_STRING : CMD_SET_FLAG, name, value,
			    0))
			die(name);
		free(name);
	}
	if (syscall(__NR_fsconfig, fs, CMD_CREATE, NULL, NULL, 0)) {
		close(fs);
		close(dmabuf);
		return -1;
	}
	m = syscall(__NR_fsmount, fs, 0, 0);
	if (m < 0 || syscall(__NR_move_mount, m, "", AT_FDCWD, target,
			     MOVE_FROM_EMPTY_PATH))
		die("mount");
	close(m);
	close(fs);
	close(dmabuf);
	return 0;
}

static inline void mount_peer(const char *mnt, const char *peer,
			      char *const *options, int count)
{
	int dir = open(mnt, O_RDONLY | O_DIRECTORY);
	int dmabuf = dir < 0 ? -1 : ioctl(dir, DAXFS_IOC_GET_DMABUF);

	if (dmabuf < 0)
		die(mnt);
	if (mount_region(dmabuf, peer, options, count))
		die("fsconfig(create)");
	close(dir);
}

#endif
