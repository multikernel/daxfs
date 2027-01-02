// SPDX-License-Identifier: GPL-2.0
/*
 * Mount regions with a corrupt superblock or tree.
 *
 * Usage: test_corrupt HEAP MOUNTPOINT
 */
#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include "peer.h"

/* From linux/dma-heap.h */
struct dma_heap_allocation_data {
	uint64_t len;
	uint32_t fd;
	uint32_t fd_flags;
	uint64_t heap_flags;
};
#define DMA_HEAP_IOC_MAGIC	'H'
#define DMA_HEAP_IOCTL_ALLOC	_IOWR(DMA_HEAP_IOC_MAGIC, 0x0, \
				      struct dma_heap_allocation_data)

#define PARTICIPANTS	2
#define BUCKETS		16

#define ROOT_REF	DAXFS_REF_MAKE(0)
#define DIRENT_REF	DAXFS_REF_MAKE(2 * sizeof(struct daxfs_inode_entry))

/* All but the cache data, which follows */
struct region {
	struct daxfs_super super;
	struct daxfs_bucket buckets[BUCKETS];
	struct daxfs_inode_entry inodes[2];
	struct daxfs_dirent_entry dirent;
	struct daxfs_set set __attribute__((aligned(64)));
	__le32 pins[DAXFS_SET_SLOTS][PARTICIPANTS];
	__le64 fill;
};

static size_t page, data_offset, total_size;
static const char *heap, *mnt;

static int alloc_region(void)
{
	struct dma_heap_allocation_data alloc = {
		.len = total_size,
		.fd_flags = O_RDWR | O_CLOEXEC,
	};
	int fd = open(heap, O_RDWR);

	if (fd < 0 || ioctl(fd, DMA_HEAP_IOCTL_ALLOC, &alloc) < 0)
		die(heap);
	close(fd);
	return alloc.fd;
}

static void insert(struct region *r, uint64_t key, uint64_t ref)
{
	struct daxfs_bucket *b = &r->buckets[(uint32_t)daxfs_hash(key) % BUCKETS];
	struct daxfs_node *node = (void *)((char *)r->inodes + DAXFS_REF_OFF(ref));

	node->next = b->head;
	b->head = htole64(ref);
}

/* A root directory with one empty file */
static void fill_region(struct region *r)
{
	int i;

	r->super.magic = htole32(DAXFS_SUPER_MAGIC);
	r->super.version = htole32(DAXFS_VERSION);
	r->super.block_size = htole32(page);
	r->super.participant_count = htole32(PARTICIPANTS);
	r->super.total_size = htole64(total_size);
	r->super.bucket_offset = htole64(offsetof(struct region, buckets));
	r->super.pool_offset = htole64(offsetof(struct region, inodes));
	r->super.pool_size = htole64(offsetof(struct region, set) -
				     offsetof(struct region, inodes));
	r->super.set_offset = htole64(offsetof(struct region, set));
	r->super.pin_offset = htole64(offsetof(struct region, pins));
	r->super.fill_offset = htole64(offsetof(struct region, fill));
	r->super.data_offset = htole64(data_offset);
	r->super.bucket_count = htole32(BUCKETS);
	r->super.set_count = htole32(1);
	r->super.pool_alloc = r->super.pool_size;
	r->super.max_inodes = htole32(2);
	r->super.next_ino = htole64(3);

	for (i = 0; i < 2; i++) {
		r->inodes[i].type = htole32(DAXFS_KEY_INODE);
		r->inodes[i].mode = htole32(i ? S_IFREG | 0644 :
						S_IFDIR | 0755);
		r->inodes[i].nlink = htole32(1);
		r->inodes[i].ino = htole64(i + 1);
		insert(r, DAXFS_KEY_MAKE(DAXFS_KEY_INODE, i + 1),
		       DAXFS_REF_MAKE(i * sizeof(r->inodes[0])));
	}
	r->inodes[0].children = htole64(DIRENT_REF);
	r->inodes[1].name = htole64(DIRENT_REF);

	r->dirent.type = htole32(DAXFS_KEY_DIRENT);
	r->dirent.name_len = htole32(4);
	r->dirent.parent_ino = htole64(DAXFS_ROOT_INO);
	r->dirent.child = htole64(DAXFS_CHILD_MAKE(S_IFREG, 0, 2));
	memcpy(r->dirent.name, "file", 4);
	insert(r, daxfs_dirent_key(DAXFS_ROOT_INO, "file", 4), DIRENT_REF);
}

static void no_change(struct region *r) { (void)r; }
static void no_participants(struct region *r) { r->super.participant_count = 0; }
static void many_participants(struct region *r)
{
	r->super.participant_count = htole32(64);
}
static void odd_buckets(struct region *r) { r->super.bucket_count = htole32(15); }
static void many_buckets(struct region *r)
{
	r->super.bucket_count = htole32(1U << 31);
}
static void too_large(struct region *r)
{
	r->super.total_size = htole64(total_size * 2);
}
static void pool_outside(struct region *r)
{
	r->super.pool_offset = htole64(1ULL << 40);
}
static void pool_wraps(struct region *r) { r->super.pool_size = htole64(-8ULL); }
static void arrays_overlap(struct region *r)
{
	r->super.set_offset = r->super.pool_offset;
}
static void many_sets(struct region *r) { r->super.set_count = htole32(-1); }
static void odd_data(struct region *r)
{
	r->super.data_offset = htole64(data_offset + 8);
}
static void no_root(struct region *r) { r->inodes[0].mode = htole32(S_IFREG); }
static void long_name(struct region *r) { r->dirent.name_len = htole32(-1); }
static void set_name(struct region *r, const char *name, size_t len)
{
	r->dirent.name_len = htole32(len);
	memcpy(r->dirent.name, name, len);
}
static void empty_name(struct region *r) { set_name(r, "", 0); }
static void dot(struct region *r) { set_name(r, ".", 1); }
static void dot_dot(struct region *r) { set_name(r, "..", 2); }
static void slash(struct region *r) { set_name(r, "../x", 4); }
static void nul(struct region *r) { set_name(r, "a\0b", 3); }
static void name_outside(struct region *r)
{
	r->inodes[0].children = htole64(DAXFS_REF_MAKE(1ULL << 40));
}
static void wrong_type(struct region *r)
{
	r->inodes[0].children = htole64(ROOT_REF);
}
/* Makes lookups of other names in the bucket go in circles */
static void chain_loop(struct region *r) { r->dirent.next = htole64(DIRENT_REF); }
static void name_loop(struct region *r) { r->dirent.dir_next = htole64(DIRENT_REF); }

static const struct {
	const char *what;
	void (*change)(struct region *r);
	int mounts;
	int names;
} cases[] = {
	{ "intact",		no_change,	   1, 1 },
	{ "no participants",	no_participants,   0, 0 },
	{ "many participants",	many_participants, 0, 0 },
	{ "odd buckets",	odd_buckets,	   0, 0 },
	{ "many buckets",	many_buckets,	   0, 0 },
	{ "too large",		too_large,	   0, 0 },
	{ "pool outside",	pool_outside,	   0, 0 },
	{ "pool wraps",		pool_wraps,	   0, 0 },
	{ "arrays overlap",	arrays_overlap,	   0, 0 },
	{ "many sets",		many_sets,	   0, 0 },
	{ "odd data",		odd_data,	   0, 0 },
	{ "no root",		no_root,	   0, 0 },
	{ "long name",		long_name,	   1, 0 },
	{ "empty name",		empty_name,	   1, 0 },
	{ "dot",		dot,		   1, 0 },
	{ "dot dot",		dot_dot,	   1, 0 },
	{ "slash",		slash,		   1, 0 },
	{ "nul",		nul,		   1, 0 },
	{ "name outside",	name_outside,	   1, 0 },
	{ "wrong type",		wrong_type,	   1, 0 },
	{ "chain loop",		chain_loop,	   1, 1 },
	{ "name loop",		name_loop,	   1, 1 },
};

static int check(unsigned int i)
{
	int fd = alloc_region(), names = 0, mounted, err = 0, want_err, j;
	struct region *r = mmap(NULL, total_size, PROT_READ | PROT_WRITE,
				MAP_SHARED, fd, 0);
	struct dirent *de;
	struct stat st;
	char path[4096];
	DIR *dir;

	if (r == MAP_FAILED)
		die("mmap");
	fill_region(r);
	cases[i].change(r);
	munmap(r, total_size);

	mounted = !mount_region(fd, mnt, NULL, 0);
	if (mounted) {
		dir = opendir(mnt);
		if (!dir)
			die("opendir");
		while ((errno = 0, de = readdir(dir)))
			names += de->d_name[0] != '.';
		err = errno;
		closedir(dir);
		snprintf(path, sizeof(path), "%s/file", mnt);
		stat(path, &st);
		for (j = 0; j < BUCKETS * 4; j++) {
			snprintf(path, sizeof(path), "%s/none%d", mnt, j);
			stat(path, &st);
		}
		if (umount(mnt))
			die("umount");
	}

	/* readdir() does not use the hash table, but finds everything else */
	want_err = mounted && cases[i].change != no_change &&
		   cases[i].change != chain_loop ? EIO : 0;
	if (mounted == cases[i].mounts && names == cases[i].names &&
	    err == want_err)
		return 0;
	printf("%s: %s, %d names, readdir: %s\n", cases[i].what,
	       mounted ? "mounted" : "not mounted", names, strerror(err));
	return 1;
}

int main(int argc, char **argv)
{
	unsigned int i;
	int ret = 0;

	if (argc != 3) {
		fprintf(stderr, "Usage: %s HEAP MOUNTPOINT\n", argv[0]);
		return 2;
	}
	heap = argv[1];
	mnt = argv[2];
	page = sysconf(_SC_PAGESIZE);
	data_offset = (sizeof(struct region) + page - 1) / page * page;
	total_size = data_offset + DAXFS_SET_SLOTS * page;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		ret |= check(i);
	return ret;
}
