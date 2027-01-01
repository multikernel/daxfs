// SPDX-License-Identifier: GPL-2.0
/*
 * mkdaxfs - Create a daxfs region in front of a directory
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 *
 * The region gets the names and attributes of everything in the directory, and
 * an empty page cache. File data stays where it is until someone reads it.
 *
 *   mkdaxfs -d /srv/data -H /dev/dma_heap/system -m /mnt
 *   mkdaxfs -d /srv/data -D /dev/dax0.0 -m /mnt
 *   mkdaxfs -d /srv/data -D /dev/mem -p 0x100000000 -s 1G
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <time.h>
#include <dirent.h>
#include <getopt.h>
#include <stdint.h>
#include <stdbool.h>
#include <linux/limits.h>
#include <sys/ioctl.h>

#include "daxfs_format.h"
#include "daxfs_version.h"

#define MIN_CACHE_SIZE		(64ULL << 20)	/* Unless -s is smaller */
#define MIN_CACHE_SETS		16
#define BYTES_PER_INODE		8192
#define SPARE_INODES		1024

static uint32_t page_size;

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

/* From lazy_cma.h */
#define LAZY_CMA_IOC_MAGIC	'H'
#define LAZY_CMA_NAME_MAX	64

struct lazy_cma_allocation_data {
	uint64_t len;
	uint64_t phys_addr;
	int32_t node;
	uint32_t pad;
	char name[LAZY_CMA_NAME_MAX];
};

#define LAZY_CMA_IOCTL_ALLOC	_IOWR(LAZY_CMA_IOC_MAGIC, 0x0, \
				      struct lazy_cma_allocation_data)

#define ALIGN(x, a) (((x) + (a) - 1) & ~((__typeof__(x))(a) - 1))

/*
 * ============================================================================
 * Scan
 * ============================================================================
 */

struct inode {
	struct stat st;
	uint32_t nlink;		/* Names found, not what stat() says */
	uint32_t first_name;
	char *target;		/* Of a symlink */
	uint32_t hash_next;
};

struct name {
	uint32_t parent;	/* Index in inodes, like child */
	uint32_t child;
	char *name;
};

/* Index 0 is the root, which has no name. Inode numbers are the index + 1. */
static struct inode *inodes;
static uint32_t inode_count, inode_cap;
static struct name *names;
static uint32_t name_count, name_cap;

/* Files with more than one link, by device and inode number */
#define LINK_HASH_SIZE	65536
static uint32_t link_hash[LINK_HASH_SIZE];

static uint64_t data_size;
static uint64_t link_size;	/* Room for symlink targets */

static void *grow(void *array, uint32_t count, uint32_t *cap, size_t size)
{
	if (count < *cap)
		return array;
	*cap = *cap ? *cap * 2 : 1024;
	array = reallocarray(array, *cap, size);
	if (!array) {
		perror("out of memory");
		exit(1);
	}
	return array;
}

static uint32_t add_inode(const struct stat *st)
{
	inodes = grow(inodes, inode_count, &inode_cap, sizeof(*inodes));
	inodes[inode_count] = (struct inode) { .st = *st };
	return inode_count++;
}

static uint32_t find_or_add_inode(const struct stat *st)
{
	uint32_t *head, i;

	if (S_ISDIR(st->st_mode) || st->st_nlink < 2)
		return add_inode(st);

	head = &link_hash[daxfs_hash(st->st_ino ^ st->st_dev) % LINK_HASH_SIZE];
	for (i = *head; i; i = inodes[i].hash_next)
		if (inodes[i].st.st_ino == st->st_ino &&
		    inodes[i].st.st_dev == st->st_dev)
			return i;
	i = add_inode(st);
	inodes[i].hash_next = *head;
	*head = i;
	return i;
}

static bool is_mount_point(int dir_fd, const char *name)
{
	struct statx stx;

	return !statx(dir_fd, name, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT, 0,
		      &stx) &&
	       (stx.stx_attributes & STATX_ATTR_MOUNT_ROOT);
}

static int read_target(int dir_fd, const char *name, uint32_t i)
{
	char target[PATH_MAX];
	ssize_t len = readlinkat(dir_fd, name, target, sizeof(target) - 1);

	if (len < 0)
		return -1;
	target[len] = '\0';
	inodes[i].target = strdup(target);
	/* Some filesystems report another size */
	inodes[i].st.st_size = len;
	link_size += ALIGN(len + 1, 64);
	return inodes[i].target ? 0 : -1;
}

/* Files the last region had no other place for, see README.md */
static void report_stage_dir(int dir_fd, const char *src_dir)
{
	int fd = openat(dir_fd, DAXFS_STAGE_DIR, O_RDONLY | O_DIRECTORY);
	DIR *dir = fd < 0 ? NULL : fdopendir(fd);
	struct dirent *de;
	int count = 0;

	if (!dir) {
		if (fd >= 0)
			close(fd);
		return;
	}
	while ((de = readdir(dir)))
		count += strcmp(de->d_name, ".") && strcmp(de->d_name, "..");
	closedir(dir);
	if (count)
		fprintf(stderr, "Warning: %s/%s has %d files of an earlier region that was not unmounted, which are left alone\n",
			src_dir, DAXFS_STAGE_DIR, count);
}

/* Takes over @fd */
static int scan_directory(int fd, uint32_t parent, const char *path)
{
	DIR *dir = fdopendir(fd);
	struct dirent *de;

	if (!dir) {
		perror(path);
		close(fd);
		return -1;
	}

	while ((errno = 0, de = readdir(dir))) {
		char *child_path;
		struct stat st;
		uint32_t i;
		int ret = 0;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (!parent && !strcmp(de->d_name, DAXFS_STAGE_DIR)) {
			report_stage_dir(fd, path);
			continue;
		}
		if (asprintf(&child_path, "%s/%s", path, de->d_name) < 0)
			exit(1);

		if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			perror(child_path);
			goto fail;
		}
		if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) &&
		    !S_ISLNK(st.st_mode)) {
			fprintf(stderr, "Warning: %s is a special file, skipped\n",
				child_path);
			free(child_path);
			continue;
		}
		if (is_mount_point(fd, de->d_name)) {
			fprintf(stderr, "Warning: %s is a mount point, skipped\n",
				child_path);
			free(child_path);
			continue;
		}

		i = find_or_add_inode(&st);
		names = grow(names, name_count, &name_cap, sizeof(*names));
		names[name_count] = (struct name) {
			.parent = parent, .child = i, .name = strdup(de->d_name),
		};
		if (!names[name_count].name)
			exit(1);
		if (!inodes[i].nlink++) {
			inodes[i].first_name = name_count;
			if (S_ISREG(st.st_mode))
				data_size += ALIGN((uint64_t)st.st_size,
						   page_size);
			if (S_ISLNK(st.st_mode))
				ret = read_target(fd, de->d_name, i);
		}
		name_count++;

		if (S_ISDIR(st.st_mode)) {
			int child = openat(fd, de->d_name,
					   O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

			if (child < 0) {
				perror(child_path);
				goto fail;
			}
			ret = scan_directory(child, i, child_path);
		} else if (ret) {
			perror(child_path);
		}
		if (ret)
			goto fail;
		free(child_path);
		continue;
fail:
		free(child_path);
		closedir(dir);
		return -1;
	}
	if (errno) {
		perror(path);
		closedir(dir);
		return -1;
	}
	closedir(dir);
	return 0;
}

static int scan(const char *src_dir)
{
	int fd = open(src_dir, O_RDONLY | O_DIRECTORY);
	struct stat st;

	if (fd < 0 || fstat(fd, &st) < 0) {
		perror(src_dir);
		return -1;
	}
	add_inode(&st);
	inodes[0].nlink = 1;
	return scan_directory(fd, 0, src_dir);
}

/*
 * ============================================================================
 * Layout
 * ============================================================================
 */

struct layout {
	uint32_t participants;
	uint32_t inodes;
	uint32_t buckets;
	uint32_t sets;
	uint64_t bucket_offset;
	uint64_t pool_offset;
	uint64_t pool_size;
	uint64_t set_offset;
	uint64_t pin_offset;
	uint64_t fill_offset;
	uint64_t data_offset;
	uint64_t total;
};

static void place(struct layout *l, uint64_t sets)
{
	uint64_t slots = sets * DAXFS_SET_SLOTS;

	l->sets = sets;
	l->set_offset = ALIGN(l->pool_offset + l->pool_size, 64);
	l->pin_offset = l->set_offset + sets * sizeof(struct daxfs_set);
	l->fill_offset = ALIGN(l->pin_offset + slots * l->participants *
			       sizeof(uint32_t), 64);
	l->data_offset = ALIGN(l->fill_offset + (slots + 63) / 64 * 8,
			       page_size);
	l->total = l->data_offset + slots * page_size;
}

/*
 * Make room for @room inodes and as many names, and use the rest of @size for
 * the page cache. Without a size, the cache has room for all files.
 */
static int calculate_layout(struct layout *l, uint64_t room, uint64_t size)
{
	uint64_t cache = data_size > MIN_CACHE_SIZE ? data_size : MIN_CACHE_SIZE;
	uint64_t used = inode_count > name_count ? inode_count : name_count;
	uint64_t buckets = 1, set_bytes = (uint64_t)DAXFS_SET_SLOTS * page_size;
	uint64_t sets;

	if (!room) {
		room = (size ? size : cache) / BYTES_PER_INODE;
		if (room < used * 2 + SPARE_INODES)
			room = used * 2 + SPARE_INODES;
	}
	if (room < used) {
		fprintf(stderr, "Error: the directory has %llu files, more than -i/--inodes\n",
			(unsigned long long)used);
		return -1;
	}

	/* One for each inode and name, and half of them stay free */
	while (buckets < room * 4)
		buckets *= 2;
	if (buckets > 1ULL << 31) {
		fprintf(stderr, "Error: too many inodes\n");
		return -1;
	}

	l->inodes = room;
	l->buckets = buckets;
	l->bucket_offset = sizeof(struct daxfs_super);
	l->pool_offset = l->bucket_offset +
			 buckets * sizeof(struct daxfs_bucket);
	l->pool_size = room * (ALIGN(sizeof(struct daxfs_inode_entry), 8) +
			       ALIGN(sizeof(struct daxfs_dirent_entry), 8)) +
		       link_size;

	if (!size) {
		place(l, (cache + set_bytes - 1) / set_bytes);
		return 0;
	}
	place(l, MIN_CACHE_SETS);
	if (l->total > size) {
		fprintf(stderr, "Error: %llu bytes are too small, this needs at least %llu\n",
			(unsigned long long)size, (unsigned long long)l->total);
		return -1;
	}
	sets = (size - l->pool_offset - l->pool_size) / set_bytes;
	if (sets > UINT32_MAX)
		sets = UINT32_MAX;
	place(l, sets);
	while (l->total > size)
		place(l, l->sets - (l->total - size + set_bytes - 1) / set_bytes);
	return 0;
}

/*
 * ============================================================================
 * Writing the region
 * ============================================================================
 */

static uint64_t pool_alloc(struct daxfs_super *super, size_t size)
{
	uint64_t off = le64toh(super->pool_alloc);

	super->pool_alloc = htole64(off + ALIGN(size, 8));
	return off;
}

static void *pool_ptr(struct daxfs_super *super, uint64_t ref)
{
	return (char *)super + le64toh(super->pool_offset) +
	       DAXFS_REF_OFF(ref);
}

static void hash_insert(struct daxfs_super *super, uint64_t key, uint64_t ref)
{
	struct daxfs_bucket *buckets = (void *)((char *)super +
					le64toh(super->bucket_offset));
	uint32_t mask = le32toh(super->bucket_count) - 1;
	uint32_t i = (uint32_t)daxfs_hash(key) & mask;
	struct daxfs_dirent_entry *de;
	uint64_t pos;

	while (buckets[i].state_key &&
	       buckets[i].state_key != htole64(DAXFS_BUCKET_MAKE(key)))
		i = (i + 1) & mask;
	buckets[i].state_key = htole64(DAXFS_BUCKET_MAKE(key));
	if (!buckets[i].value) {
		buckets[i].value = htole64(ref);
		return;
	}

	/* Another name has the same key */
	for (pos = le64toh(buckets[i].value); ; pos = le64toh(de->next)) {
		de = pool_ptr(super, pos);
		if (!de->next)
			break;
	}
	de->next = htole64(ref);
}

static uint64_t encode_time(const struct timespec *ts)
{
	return htole64((uint64_t)ts->tv_sec * 1000000000ULL + ts->tv_nsec);
}

static uint64_t write_inode(struct daxfs_super *super, uint32_t i)
{
	struct inode *inode = &inodes[i];
	uint64_t ref = DAXFS_REF_MAKE(pool_alloc(super,
					sizeof(struct daxfs_inode_entry)));
	struct daxfs_inode_entry *entry = pool_ptr(super, ref);

	entry->type = htole32(DAXFS_KEY_INODE);
	entry->mode = htole32(inode->st.st_mode);
	entry->uid = htole32(inode->st.st_uid);
	entry->gid = htole32(inode->st.st_gid);
	entry->nlink = htole32(inode->nlink);
	entry->flags = htole32(inode->nlink > 1 ? DAXFS_INODE_HARDLINK : 0);
	entry->ino = htole64(i + 1);
	entry->mtime = encode_time(&inode->st.st_mtim);
	entry->ctime = encode_time(&inode->st.st_ctim);
	entry->host_ino = htole64(inode->st.st_ino);
	if (!S_ISDIR(inode->st.st_mode)) {
		entry->size = htole64(inode->st.st_size);
		entry->host_valid = entry->size;
	}
	if (inode->target) {
		size_t cap = ALIGN(strlen(inode->target) + 1, 64);
		uint64_t link = DAXFS_REF_MAKE(pool_alloc(super, cap));

		strcpy(pool_ptr(super, link), inode->target);
		entry->link = htole64(link);
		entry->link_cap = htole64(cap);
	}
	hash_insert(super, DAXFS_KEY_MAKE(DAXFS_KEY_INODE, (uint64_t)i + 1),
		    ref);
	return ref;
}

static uint64_t write_name(struct daxfs_super *super, const struct name *name,
			   struct daxfs_inode_entry *parent)
{
	uint64_t ref = DAXFS_REF_MAKE(pool_alloc(super,
					sizeof(struct daxfs_dirent_entry)));
	struct daxfs_dirent_entry *de = pool_ptr(super, ref);
	uint64_t parent_ino = (uint64_t)name->parent + 1;
	uint64_t ino = (uint64_t)name->child + 1;
	size_t len = strlen(name->name);

	de->type = htole32(DAXFS_KEY_DIRENT);
	de->name_len = htole32(len);
	de->parent_ino = htole64(parent_ino);
	de->child = htole64(DAXFS_CHILD_MAKE(inodes[name->child].st.st_mode, 0,
					     ino));
	de->host = htole64(ino);
	memcpy(de->name, name->name, len);
	de->dir_next = parent->children;
	parent->children = htole64(ref);
	hash_insert(super, daxfs_dirent_key(parent_ino, name->name, len), ref);
	return ref;
}

static int write_region(void *mem, const struct layout *l)
{
	struct daxfs_super *super = mem;
	uint64_t *refs = calloc(inode_count, sizeof(*refs));
	uint64_t fsid;
	uint32_t i;

	if (!refs || getrandom(&fsid, sizeof(fsid), 0) != sizeof(fsid)) {
		perror("mkdaxfs");
		free(refs);
		return -1;
	}

	/* The cache has no pages yet, so its data can stay as it is */
	memset(mem, 0, l->data_offset);

	super->version = htole32(DAXFS_VERSION);
	super->block_size = htole32(page_size);
	super->participant_count = htole32(l->participants);
	super->total_size = htole64(l->total);
	super->fsid = htole64(fsid);
	super->bucket_offset = htole64(l->bucket_offset);
	super->pool_offset = htole64(l->pool_offset);
	super->pool_size = htole64(l->pool_size);
	super->set_offset = htole64(l->set_offset);
	super->pin_offset = htole64(l->pin_offset);
	super->fill_offset = htole64(l->fill_offset);
	super->data_offset = htole64(l->data_offset);
	super->bucket_count = htole32(l->buckets);
	super->set_count = htole32(l->sets);
	super->max_inodes = htole32(l->inodes);
	super->next_ino = htole64((uint64_t)inode_count + 1);
	/* A mount of an earlier region here must not find its id again */
	super->id_count = htole64(time(NULL));

	for (i = 0; i < inode_count; i++)
		refs[i] = write_inode(super, i);
	for (i = 0; i < name_count; i++) {
		struct daxfs_inode_entry *parent, *child;
		uint64_t ref;

		parent = pool_ptr(super, refs[names[i].parent]);
		child = pool_ptr(super, refs[names[i].child]);
		ref = write_name(super, &names[i], parent);
		if (inodes[names[i].child].first_name == i) {
			child->name = htole64(ref);
			child->host_name = htole64(ref);
		}
	}
	free(refs);

	__atomic_store_n(&super->magic, htole32(DAXFS_SUPER_MAGIC),
			 __ATOMIC_RELEASE);
	return 0;
}

/*
 * ============================================================================
 * Mount
 * ============================================================================
 */

/* New mount API constants (may not be in older headers) */
#ifndef FSCONFIG_SET_STRING
#define FSCONFIG_SET_STRING	1
#endif
#ifndef FSCONFIG_SET_FD
#define FSCONFIG_SET_FD		5
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE	6
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH	0x00000004
#endif

static inline int sys_fsopen(const char *fstype, unsigned int flags)
{
	return syscall(__NR_fsopen, fstype, flags);
}

static inline int sys_fsconfig(int fd, unsigned int cmd, const char *key,
			       const void *value, int aux)
{
	return syscall(__NR_fsconfig, fd, cmd, key, value, aux);
}

static inline int sys_fsmount(int fd, unsigned int flags, unsigned int attr_flags)
{
	return syscall(__NR_fsmount, fd, flags, attr_flags);
}

static inline int sys_move_mount(int from_dfd, const char *from_path,
				 int to_dfd, const char *to_path,
				 unsigned int flags)
{
	return syscall(__NR_move_mount, from_dfd, from_path,
		       to_dfd, to_path, flags);
}

/* Mount a dma-buf, or memory at @phys if there is none */
static int mount_region(int dmabuf_fd, unsigned long long phys, size_t size,
			const char *src_dir, const char *mountpoint)
{
	int fs_fd, mnt_fd, ret;
	char buf[64];

	fs_fd = sys_fsopen("daxfs", 0);
	if (fs_fd < 0) {
		perror("fsopen(daxfs)");
		return -1;
	}

	if (dmabuf_fd >= 0) {
		ret = sys_fsconfig(fs_fd, FSCONFIG_SET_FD, "dmabuf", NULL,
				   dmabuf_fd);
	} else {
		snprintf(buf, sizeof(buf), "0x%llx", phys);
		ret = sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "phys", buf, 0);
		snprintf(buf, sizeof(buf), "%zu", size);
		if (!ret)
			ret = sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "size",
					   buf, 0);
	}
	if (!ret)
		ret = sys_fsconfig(fs_fd, FSCONFIG_SET_STRING, "export",
				   src_dir, 0);
	if (!ret)
		ret = sys_fsconfig(fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0);
	if (ret < 0) {
		perror("fsconfig");
		close(fs_fd);
		return -1;
	}

	mnt_fd = sys_fsmount(fs_fd, 0, 0);
	close(fs_fd);
	if (mnt_fd < 0) {
		perror("fsmount");
		return -1;
	}
	ret = sys_move_mount(mnt_fd, "", AT_FDCWD, mountpoint,
			     MOVE_MOUNT_F_EMPTY_PATH);
	if (ret < 0)
		perror("move_mount");
	close(mnt_fd);
	return ret;
}

/*
 * ============================================================================
 * Memory
 * ============================================================================
 */

/*
 * Read physical address and size of a Device-DAX device from sysfs.
 * For /dev/daxX.Y, reads /sys/bus/dax/devices/daxX.Y/resource and size.
 * Returns 0 on success, -1 if not a DAX device (no sysfs entry).
 */
static int dax_device_info(const char *dev_path, unsigned long long *phys_out,
			   size_t *size_out)
{
	const char *devname;
	char sysfs_path[PATH_MAX];
	char buf[64];
	FILE *f;

	/* Extract device name: "/dev/dax0.0" -> "dax0.0" */
	devname = strrchr(dev_path, '/');
	devname = devname ? devname + 1 : dev_path;

	snprintf(sysfs_path, sizeof(sysfs_path),
		 "/sys/bus/dax/devices/%s/resource", devname);
	f = fopen(sysfs_path, "r");
	if (!f)
		return -1;
	if (!fgets(buf, sizeof(buf), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	*phys_out = strtoull(buf, NULL, 0);

	snprintf(sysfs_path, sizeof(sysfs_path),
		 "/sys/bus/dax/devices/%s/size", devname);
	f = fopen(sysfs_path, "r");
	if (!f)
		return -1;
	if (!fgets(buf, sizeof(buf), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	*size_out = strtoull(buf, NULL, 0);

	return 0;
}

static void *map_heap(const char *path, size_t size, int *dmabuf_fd)
{
	struct dma_heap_allocation_data alloc = {
		.len = size,
		.fd_flags = O_RDWR | O_CLOEXEC,
	};
	int fd = open(path, O_RDWR);

	if (fd < 0) {
		perror(path);
		return MAP_FAILED;
	}
	if (ioctl(fd, DMA_HEAP_IOCTL_ALLOC, &alloc) < 0) {
		perror("DMA_HEAP_IOCTL_ALLOC");
		close(fd);
		return MAP_FAILED;
	}
	close(fd);
	*dmabuf_fd = alloc.fd;
	printf("Allocated %zu bytes from %s\n", size, path);
	return mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, alloc.fd,
		    0);
}

/*
 * @path is a Device-DAX device, or an allocator like /dev/lazy_cma. With an
 * address in @phys, it is anything that maps physical memory, like /dev/mem.
 */
static void *map_dax(const char *path, size_t size, unsigned long long *phys)
{
	size_t dax_size = 0;
	off_t offset = 0;
	void *mem;
	int fd;

	fd = open(path, O_RDWR | O_SYNC);
	if (fd < 0) {
		perror(path);
		return MAP_FAILED;
	}

	if (!dax_device_info(path, phys, &dax_size)) {
		printf("DAX device %s: phys=0x%llx size=%zu\n", path, *phys,
		       dax_size);
		if (size > dax_size) {
			fprintf(stderr, "Error: %zu bytes are needed, the device has %zu\n",
				size, dax_size);
			close(fd);
			return MAP_FAILED;
		}
	} else {
		if (!*phys) {
			struct lazy_cma_allocation_data alloc = {
				.len = size, .node = -1, .name = "daxfs",
			};

			if (ioctl(fd, LAZY_CMA_IOCTL_ALLOC, &alloc) < 0) {
				perror("LAZY_CMA_IOCTL_ALLOC");
				close(fd);
				return MAP_FAILED;
			}
			*phys = alloc.phys_addr;
			printf("Allocated %zu bytes from %s at phys=0x%llx\n",
			       size, path, *phys);
		}
		offset = *phys;
	}

	mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
	close(fd);
	return mem;
}

static void print_version(void)
{
	printf("mkdaxfs (daxfs) %s\n", DAXFS_RELEASE_STRING);
	printf("region format: v%d\n", DAXFS_VERSION);
}

static void print_usage(const char *prog)
{
	fprintf(stderr, "Usage: %s -d DIR (-H HEAP | -D DEVICE) [OPTIONS]\n", prog);
	fprintf(stderr, "\nCreate a daxfs region in front of a directory. Changes are written back to it.\n");
	fprintf(stderr, "\nOptions:\n");
	fprintf(stderr, "  -d, --directory DIR    The directory. Only access it through daxfs from now on\n");
	fprintf(stderr, "  -H, --heap PATH        Allocate from a DMA heap (e.g., /dev/dma_heap/system), needs -m\n");
	fprintf(stderr, "  -D, --dax PATH         Use a device (e.g., /dev/dax0.0, /dev/lazy_cma)\n");
	fprintf(stderr, "  -p, --phys ADDR        Use memory at this address, with -D /dev/mem\n");
	fprintf(stderr, "  -s, --size SIZE        Size of the region (default: enough to cache all files)\n");
	fprintf(stderr, "  -m, --mountpoint DIR   Mount it there, and do the disk I/O from this mount\n");
	fprintf(stderr, "  -i, --inodes N         Room for this many files and names (default: one per 8 KB)\n");
	fprintf(stderr, "  -n, --participants N   How many mounts can share the region (default: %d, at most %d)\n",
		DAXFS_DEFAULT_PARTICIPANTS, DAXFS_MAX_PARTICIPANTS);
	fprintf(stderr, "  -v, --version          Show the version\n");
	fprintf(stderr, "  -h, --help             Show this help\n");
	fprintf(stderr, "\nExamples:\n");
	fprintf(stderr, "  %s -d /srv/data -H /dev/dma_heap/system -m /mnt\n", prog);
	fprintf(stderr, "  %s -d /srv/data -D /dev/dax0.0 -m /mnt\n", prog);
	fprintf(stderr, "  %s -d /srv/data -D /dev/mem -p 0x100000000 -s 1G\n", prog);
}

/* Returns 0 for anything that is not a positive number with K, M, G or T */
static uint64_t parse_size(const char *arg)
{
	char *end;
	uint64_t n = strtoull(arg, &end, 0);
	int shift = 0;

	switch (*end) {
	case 'T': case 't':
		shift += 10;
		/* fall through */
	case 'G': case 'g':
		shift += 10;
		/* fall through */
	case 'M': case 'm':
		shift += 10;
		/* fall through */
	case 'K': case 'k':
		shift += 10;
		end++;
	}
	if (*arg == '-' || *end || n > UINT64_MAX >> shift)
		return 0;
	return n << shift;
}

int main(int argc, char *argv[])
{
	static const struct option long_options[] = {
		{"directory", required_argument, 0, 'd'},
		{"heap", required_argument, 0, 'H'},
		{"dax", required_argument, 0, 'D'},
		{"phys", required_argument, 0, 'p'},
		{"size", required_argument, 0, 's'},
		{"mountpoint", required_argument, 0, 'm'},
		{"inodes", required_argument, 0, 'i'},
		{"participants", required_argument, 0, 'n'},
		{"version", no_argument, 0, 'v'},
		{"help", no_argument, 0, 'h'},
		{0, 0, 0, 0}
	};
	struct layout l = { .participants = DAXFS_DEFAULT_PARTICIPANTS };
	char *src_dir = NULL, *heap_path = NULL, *dax_path = NULL;
	char *mountpoint = NULL;
	unsigned long long phys = 0;
	uint64_t size = 0, room = 0;
	int dmabuf_fd = -1, opt;
	void *mem;

	page_size = sysconf(_SC_PAGESIZE);

	while ((opt = getopt_long(argc, argv, "d:H:D:p:s:m:i:n:vh",
				  long_options, NULL)) != -1) {
		switch (opt) {
		case 'd':
			src_dir = realpath(optarg, NULL);
			if (!src_dir) {
				perror(optarg);
				return 1;
			}
			break;
		case 'H':
			heap_path = optarg;
			break;
		case 'D':
			dax_path = optarg;
			break;
		case 'p':
			phys = strtoull(optarg, NULL, 0);
			break;
		case 's':
			size = parse_size(optarg);
			if (!size) {
				fprintf(stderr, "Error: bad size '%s'\n", optarg);
				return 1;
			}
			break;
		case 'm':
			mountpoint = optarg;
			break;
		case 'i':
			room = parse_size(optarg);
			if (!room || room > DAXFS_MAX_INO) {
				fprintf(stderr, "Error: bad number of inodes '%s'\n",
					optarg);
				return 1;
			}
			break;
		case 'n':
			l.participants = strtoul(optarg, NULL, 0);
			if (!l.participants ||
			    l.participants > DAXFS_MAX_PARTICIPANTS) {
				fprintf(stderr, "Error: participants must be 1 to %d\n",
					DAXFS_MAX_PARTICIPANTS);
				return 1;
			}
			break;
		case 'v':
			print_version();
			return 0;
		case 'h':
			print_usage(argv[0]);
			return 0;
		default:
			print_usage(argv[0]);
			return 1;
		}
	}

	if (!src_dir || !heap_path == !dax_path || optind != argc) {
		fprintf(stderr, "Error: need -d/--directory and either -H/--heap or -D/--dax\n");
		print_usage(argv[0]);
		return 1;
	}
	if (heap_path && !mountpoint) {
		fprintf(stderr, "Error: -H/--heap needs -m/--mountpoint, or the memory is lost again\n");
		return 1;
	}

	printf("Scanning %s...\n", src_dir);
	if (scan(src_dir) < 0)
		return 1;
	printf("Found %u inodes with %u names, %.2f MB of data\n", inode_count,
	       name_count, (double)data_size / (1 << 20));

	if (calculate_layout(&l, room, size) < 0)
		return 1;
	/* The rest of what was asked for is less than one cache set */
	size = ALIGN(size ? size : l.total, page_size);
	printf("Region of %.2f MB: %.2f MB for names and inodes, %.2f MB of page cache, %u participants\n",
	       (double)size / (1 << 20),
	       (double)(l.set_offset - l.bucket_offset) / (1 << 20),
	       (double)(l.total - l.data_offset) / (1 << 20), l.participants);

	mem = heap_path ? map_heap(heap_path, size, &dmabuf_fd) :
			  map_dax(dax_path, size, &phys);
	if (mem == MAP_FAILED) {
		perror("cannot map the region");
		return 1;
	}
	if (write_region(mem, &l) < 0)
		return 1;
	munmap(mem, size);

	if (!mountpoint) {
		printf("Done. Use mount -t daxfs -o phys=0x%llx,size=%llu,export=%s none /mnt\n",
		       phys, (unsigned long long)size, src_dir);
		return 0;
	}
	if (mount_region(dmabuf_fd, phys, size, src_dir, mountpoint) < 0)
		return 1;
	printf("Done. Mounted daxfs on %s\n", mountpoint);
	return 0;
}
