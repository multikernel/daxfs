// SPDX-License-Identifier: GPL-2.0
/*
 * Mount images with a corrupt root directory, without the validate option.
 * The directory entries end where the region ends, so that the kernel hits
 * unmapped memory if it reads too far.
 *
 * Usage: test_corrupt HEAP MOUNTPOINT EXPORT_DIR
 */
#include <dirent.h>
#include <endian.h>
#include <fcntl.h>
#include <linux/dma-heap.h>
#include <linux/mount.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../include/daxfs_format.h"

#define SLOTS	16

static const char *heap, *mnt, *export_dir;
static size_t page;

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static int alloc_region(size_t size)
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

/* [super][pcache: header, slots, data][base: inodes, directory entry] */
static int make_image(uint64_t dir_size, uint64_t dir_offset, uint16_t name_len)
{
	size_t pcache_size = (2 + SLOTS) * page;
	size_t base_offset = page + pcache_size;
	size_t size = base_offset + 2 * page;
	int fd = alloc_region(size);
	char *mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	struct daxfs_super *super = (void *)mem;
	struct daxfs_pcache_header *pcache = (void *)(mem + page);
	struct daxfs_base_inode *inodes = (void *)(mem + base_offset);
	struct daxfs_dirent *de = (void *)(mem + size - DAXFS_DIRENT_SIZE);

	if (mem == MAP_FAILED)
		die("mmap");

	super->magic = htole32(DAXFS_SUPER_MAGIC);
	super->version = htole32(DAXFS_VERSION);
	super->block_size = htole32(page);
	super->total_size = htole64(size);
	super->base_offset = htole64(base_offset);
	super->base_size = htole64(2 * page);
	super->inode_count = htole32(2);
	super->root_inode = htole32(DAXFS_ROOT_INO);
	super->data_offset = htole64(page);
	super->pcache_offset = htole64(page);
	super->pcache_size = htole64(pcache_size);
	super->pcache_slot_count = htole32(SLOTS);

	pcache->magic = htole32(DAXFS_PCACHE_MAGIC);
	pcache->version = htole32(DAXFS_PCACHE_VERSION);
	pcache->slot_meta_offset = htole64(page);
	pcache->slot_data_offset = htole64(2 * page);

	inodes[0].ino = htole32(1);
	inodes[0].mode = htole32(S_IFDIR | 0755);
	inodes[0].nlink = htole32(2);
	inodes[0].size = htole64(dir_size);
	inodes[0].data_offset = htole64(dir_offset);
	inodes[1].ino = htole32(2);
	inodes[1].mode = htole32(S_IFREG | 0644);
	inodes[1].nlink = htole32(1);

	de->ino = htole32(2);
	de->mode = htole32(S_IFREG | 0644);
	de->name_len = htole16(name_len);
	memset(de->name, 'A', sizeof(de->name));

	munmap(mem, size);
	return fd;
}

static void mount_image(int dmabuf)
{
	int fs = syscall(__NR_fsopen, "daxfs", 0);
	int m;

	if (fs < 0)
		die("fsopen");
	if (syscall(__NR_fsconfig, fs, FSCONFIG_SET_FD, "dmabuf", NULL, dmabuf) ||
	    syscall(__NR_fsconfig, fs, FSCONFIG_SET_STRING, "export",
		    export_dir, 0) ||
	    syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0))
		die("fsconfig");
	m = syscall(__NR_fsmount, fs, 0, 0);
	if (m < 0 || syscall(__NR_move_mount, m, "", AT_FDCWD, mnt,
			     MOVE_MOUNT_F_EMPTY_PATH))
		die("mount");
	close(m);
	close(fs);
	close(dmabuf);
}

static void check(const char *what, uint64_t dir_size, uint64_t dir_offset,
		  uint16_t name_len, int want_entries)
{
	int entries = 0;
	struct dirent *d;
	DIR *dir;

	mount_image(make_image(dir_size, dir_offset, name_len));

	dir = opendir(mnt);
	if (!dir)
		die("opendir");
	while ((d = readdir(dir))) {
		if (d->d_name[0] == '.')
			continue;
		entries++;
		if (strlen(d->d_name) != DAXFS_NAME_MAX) {
			fprintf(stderr, "%s: name of %zu bytes\n", what,
				strlen(d->d_name));
			exit(1);
		}
	}
	closedir(dir);
	if (syscall(__NR_umount2, mnt, 0))
		die("umount");

	if (entries != want_entries) {
		fprintf(stderr, "%s: %d entries, expected %d\n", what, entries,
			want_entries);
		exit(1);
	}
}

int main(int argc, char **argv)
{
	uint64_t last;

	if (argc != 4) {
		fprintf(stderr, "Usage: %s HEAP MOUNTPOINT EXPORT_DIR\n", argv[0]);
		return 1;
	}
	heap = argv[1];
	mnt = argv[2];
	export_dir = argv[3];
	page = sysconf(_SC_PAGESIZE);
	last = 2 * page - DAXFS_DIRENT_SIZE;

	check("intact", DAXFS_DIRENT_SIZE, last, DAXFS_NAME_MAX, 1);
	check("directory too long", 1000 * DAXFS_DIRENT_SIZE, last,
	      DAXFS_NAME_MAX, 0);
	check("directory out of range", DAXFS_DIRENT_SIZE, 1ULL << 40,
	      DAXFS_NAME_MAX, 0);
	check("name too long", DAXFS_DIRENT_SIZE, last, UINT16_MAX, 1);
	return 0;
}
