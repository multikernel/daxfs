// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs-inspect - Show what is in a daxfs region
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 *
 * The region is only read, through the dma-buf of a mount or /dev/mem.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdbool.h>
#include <endian.h>

#include "daxfs_format.h"
#include "daxfs_version.h"

#define MB(bytes)	((double)(bytes) / (1 << 20))

static char *mem;
static size_t mem_size;
static struct daxfs_super *super;

static uint64_t load64(const __le64 *p)
{
	return le64toh(__atomic_load_n(p, __ATOMIC_ACQUIRE));
}

/* Get the region of a mount from its options in mountinfo */
static int get_mount_region(const char *mount_point, uint64_t *phys,
			    size_t *size)
{
	char resolved[PATH_MAX];
	char *line = NULL;
	size_t len = 0;
	FILE *fp;

	*phys = 0;
	*size = 0;
	if (!realpath(mount_point, resolved)) {
		perror(mount_point);
		return -1;
	}
	fp = fopen("/proc/self/mountinfo", "r");
	if (!fp) {
		perror("/proc/self/mountinfo");
		return -1;
	}

	/* The last mount at a path is the one on top */
	while (getline(&line, &len, fp) != -1) {
		char path[PATH_MAX], type[64], *options, *opt, *dash;

		dash = strstr(line, " - ");
		if (!dash || sscanf(line, "%*s %*s %*s %*s %4095s", path) != 1 ||
		    strcmp(path, resolved))
			continue;
		*size = 0;
		if (sscanf(dash, " - %63s", type) != 1 || strcmp(type, "daxfs"))
			continue;
		options = strrchr(line, ' ');
		for (opt = strtok(options, " ,\n"); opt;
		     opt = strtok(NULL, ",\n")) {
			if (!strncmp(opt, "size=", 5))
				*size = strtoull(opt + 5, NULL, 0);
			if (!strncmp(opt, "phys=", 5))
				*phys = strtoull(opt + 5, NULL, 0);
		}
	}
	free(line);
	fclose(fp);

	if (!*size) {
		fprintf(stderr, "Error: %s is not a daxfs mount\n", mount_point);
		return -1;
	}
	return 0;
}

static int map_region(int fd, uint64_t offset, size_t size)
{
	mem_size = size;
	mem = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, offset);
	close(fd);
	if (mem == MAP_FAILED) {
		perror("mmap");
		return -1;
	}
	return 0;
}

static int open_phys(uint64_t phys, size_t size)
{
	int fd = open("/dev/mem", O_RDONLY | O_SYNC);

	if (fd < 0) {
		perror("/dev/mem");
		return -1;
	}
	return map_region(fd, phys, size);
}

static int open_mount(const char *mount_point)
{
	uint64_t phys;
	size_t size;
	int fd, buf;

	if (get_mount_region(mount_point, &phys, &size) < 0)
		return -1;
	fd = open(mount_point, O_RDONLY);
	if (fd < 0) {
		perror(mount_point);
		return -1;
	}
	buf = ioctl(fd, DAXFS_IOC_GET_DMABUF);
	close(fd);
	if (buf >= 0)
		return map_region(buf, 0, size);
	if (errno == ENOENT && phys)
		return open_phys(phys, size);
	perror("DAXFS_IOC_GET_DMABUF");
	return -1;
}

/* Returns the array at @offset, or exits if it is not in the region */
static void *array(__le64 offset, uint64_t len)
{
	uint64_t off = le64toh(offset);

	if (off > mem_size || len > mem_size - off) {
		fprintf(stderr, "Error: bad superblock, 0x%llx bytes at 0x%llx\n",
			(unsigned long long)len, (unsigned long long)off);
		exit(1);
	}
	return mem + off;
}

static int check_super(void)
{
	super = (void *)mem;
	if (mem_size < sizeof(*super) ||
	    le32toh(super->magic) != DAXFS_SUPER_MAGIC) {
		fprintf(stderr, "Error: there is no daxfs region here\n");
		return -1;
	}
	if (le32toh(super->version) != DAXFS_VERSION) {
		fprintf(stderr, "Error: region format v%u, this tool knows v%u\n",
			le32toh(super->version), DAXFS_VERSION);
		return -1;
	}
	return 0;
}

static void print_participants(void)
{
	uint32_t count = le32toh(super->participant_count), i;
	uint64_t storage = load64(&super->storage);

	printf("\nParticipants (room for %u):\n", count);
	for (i = 0; i < count && i < DAXFS_MAX_PARTICIPANTS; i++) {
		uint64_t id = load64(&super->participants[i].id);

		if (!id)
			continue;
		printf("  %2u: id 0x%llx, beat %llu%s%s\n", i,
		       (unsigned long long)(id & ~DAXFS_ID_DEAD),
		       (unsigned long long)load64(&super->participants[i].beat),
		       id == storage ? ", does the disk I/O" : "",
		       id & DAXFS_ID_DEAD ? ", dead" : "");
	}
	if (!storage)
		printf("  Nobody does the disk I/O, remount one with the export option\n");
}

static void print_cache(void)
{
	static const char *const names[] = {
		"free", "pending", "filling", "valid", "evicting", "failed",
	};
	uint32_t set_count = le32toh(super->set_count), i, j;
	uint64_t slots = (uint64_t)set_count * DAXFS_SET_SLOTS;
	uint32_t participants = le32toh(super->participant_count), p;
	struct daxfs_set *sets = array(super->set_offset,
				       set_count * sizeof(*sets));
	__le32 *pins = array(super->pin_offset,
			     slots * participants * sizeof(*pins));
	uint64_t states[16] = {}, dirty = 0, flushing = 0, pinned = 0;

	for (i = 0; i < set_count; i++) {
		for (j = 0; j < DAXFS_SET_SLOTS; j++) {
			uint64_t state = load64(&sets[i].slots[j].state);

			states[DAXFS_SLOT_STATE(state)]++;
			dirty += !!(state & DAXFS_SLOT_DIRTY);
			flushing += !!(state & DAXFS_SLOT_FLUSHING);
			for (p = 0; p < participants; p++)
				if (pins[((uint64_t)i * DAXFS_SET_SLOTS + j) *
					 participants + p])
					break;
			pinned += p < participants;
		}
	}

	printf("\nPage cache:\n");
	printf("  Size:            %llu pages, %.2f MB\n",
	       (unsigned long long)slots,
	       MB(slots * le32toh(super->block_size)));
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (states[i])
			printf("  %-16s %llu\n", names[i],
			       (unsigned long long)states[i]);
	printf("  %-16s %llu\n", "dirty", (unsigned long long)dirty);
	printf("  %-16s %llu\n", "flushing", (unsigned long long)flushing);
	printf("  %-16s %llu\n", "pinned", (unsigned long long)pinned);
}

static int cmd_status(void)
{
	uint64_t pool_size = le64toh(super->pool_size);
	uint64_t pool_used = load64(&super->pool_alloc);

	printf("Region:\n");
	printf("  Format:          v%u\n", le32toh(super->version));
	printf("  Page size:       %u\n", le32toh(super->block_size));
	printf("  Size:            %.2f MB\n", MB(le64toh(super->total_size)));
	printf("  Names, inodes:   %.2f MB of %.2f MB used\n", MB(pool_used),
	       MB(pool_size));
	printf("  Flushes:         %llu asked for, %llu done, last error in %llu\n",
	       (unsigned long long)load64(&super->sync_req),
	       (unsigned long long)load64(&super->sync_done),
	       (unsigned long long)load64(&super->sync_failed));
	if (load64(&super->recover_lock))
		printf("  Recovery:        by 0x%llx\n",
		       (unsigned long long)load64(&super->recover_lock));

	print_participants();
	print_cache();
	return 0;
}

static void *pool_ptr(uint64_t ref, size_t size)
{
	char *pool = array(super->pool_offset, le64toh(super->pool_size));
	uint64_t off = DAXFS_REF_OFF(ref);

	if (!(ref & 1) || off > le64toh(super->pool_size) ||
	    size > le64toh(super->pool_size) - off)
		return NULL;
	return pool + off;
}

static int cmd_tree(void)
{
	uint32_t bucket_count = le32toh(super->bucket_count), i;
	struct daxfs_bucket *buckets = array(super->bucket_offset,
				(uint64_t)bucket_count * sizeof(*buckets));
	uint64_t used = 0, files = 0, dirs = 0, links = 0, deleted = 0;
	uint64_t changed = 0, locked = 0, names = 0, old_names = 0;
	uint64_t staged = 0;
	/* More than there can be, in case a chain is a circle */
	uint64_t limit = le64toh(super->pool_size) / sizeof(struct daxfs_node);

	for (i = 0; i < bucket_count; i++) {
		uint64_t ref = load64(&buckets[i].head);
		struct daxfs_node *node;

		used += !!ref;
		for (; ref && limit--; ref = load64(&node->next)) {
			struct daxfs_inode_entry *entry;
			struct daxfs_dirent_entry *de;

			node = pool_ptr(ref, sizeof(*node));
			if (!node)
				break;
			if (node->type == htole32(DAXFS_KEY_DIRENT)) {
				de = pool_ptr(ref, sizeof(*de));
				if (!de)
					break;
				if (load64(&de->child))
					names++;
				else
					old_names++;
				continue;
			}

			entry = pool_ptr(ref, sizeof(*entry));
			if (!entry)
				break;
			if (!le32toh(entry->nlink))
				deleted++;
			else if (S_ISDIR(le32toh(entry->mode)))
				dirs++;
			else if (S_ISLNK(le32toh(entry->mode)))
				links++;
			else
				files++;
			changed += entry->change != entry->clean;
			staged += le64toh(entry->host_name) == DAXFS_HOST_STAGED;
			if (entry->lock) {
				printf("Inode %llu is locked by 0x%llx\n",
				       (unsigned long long)le64toh(entry->ino),
				       (unsigned long long)le64toh(entry->lock));
				locked++;
			}
		}
	}

	printf("Inodes:\n");
	printf("  Files:           %llu\n", (unsigned long long)files);
	printf("  Directories:     %llu\n", (unsigned long long)dirs);
	printf("  Symlinks:        %llu\n", (unsigned long long)links);
	printf("  Deleted:         %llu\n", (unsigned long long)deleted);
	printf("  Changed:         %llu\n", (unsigned long long)changed);
	printf("  In %s:       %llu\n", DAXFS_STAGE_DIR,
	       (unsigned long long)staged);
	printf("  Locked:          %llu\n", (unsigned long long)locked);
	printf("\nNames:\n");
	printf("  In use:          %llu\n", (unsigned long long)names);
	printf("  Deleted:         %llu\n", (unsigned long long)old_names);
	printf("\nHash table:\n");
	printf("  Used:            %llu of %u buckets\n",
	       (unsigned long long)used, bucket_count);
	return 0;
}

static int cmd_declare_dead(const char *mount_point, const char *arg)
{
	__u64 id = strtoull(arg, NULL, 0);
	int fd = open(mount_point, O_RDONLY);

	if (fd < 0) {
		perror(mount_point);
		return 1;
	}
	if (ioctl(fd, DAXFS_IOC_DECLARE_DEAD, &id) < 0) {
		fprintf(stderr, "Error: cannot declare %s dead: %s\n", arg,
			errno == ESRCH ? "no such participant" :
			errno == EBUSY ? "this is the mount itself" :
			strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	return 0;
}

static void print_version(void)
{
	printf("daxfs-inspect (daxfs) %s\n", DAXFS_RELEASE_STRING);
	printf("region format: v%d\n", DAXFS_VERSION);
}

static void print_usage(const char *prog)
{
	fprintf(stderr, "Usage: %s <command> [options]\n", prog);
	fprintf(stderr, "\nCommands:\n");
	fprintf(stderr, "  status             Show the participants and the page cache\n");
	fprintf(stderr, "  tree               Count inodes and names\n");
	fprintf(stderr, "  declare-dead ID    Release what a participant had, needs -m.\n");
	fprintf(stderr, "                     Its kernel must have stopped, or files get corrupted\n");
	fprintf(stderr, "\nOptions:\n");
	fprintf(stderr, "  -m, --mount PATH   Mount point\n");
	fprintf(stderr, "  -p, --phys ADDR    Physical address, read from /dev/mem\n");
	fprintf(stderr, "  -s, --size SIZE    Size of the region, with -p\n");
	fprintf(stderr, "  -v, --version      Show the version\n");
	fprintf(stderr, "  -h, --help         Show this help\n");
}

int main(int argc, char *argv[])
{
	static const struct option long_options[] = {
		{"mount", required_argument, 0, 'm'},
		{"phys", required_argument, 0, 'p'},
		{"size", required_argument, 0, 's'},
		{"version", no_argument, 0, 'v'},
		{"help", no_argument, 0, 'h'},
		{0, 0, 0, 0}
	};
	const char *mount_point = NULL, *command;
	uint64_t phys = 0;
	size_t size = 0;
	char *end;
	int opt;

	while ((opt = getopt_long(argc, argv, "m:p:s:vh", long_options,
				  NULL)) != -1) {
		switch (opt) {
		case 'm':
			mount_point = optarg;
			break;
		case 'p':
			phys = strtoull(optarg, NULL, 0);
			break;
		case 's':
			size = strtoull(optarg, &end, 0);
			if (*end == 'K' || *end == 'k')
				size <<= 10;
			else if (*end == 'M' || *end == 'm')
				size <<= 20;
			else if (*end == 'G' || *end == 'g')
				size <<= 30;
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

	command = optind < argc ? argv[optind++] : "";
	if (!strcmp(command, "declare-dead") && mount_point && optind < argc)
		return cmd_declare_dead(mount_point, argv[optind]);

	if ((strcmp(command, "status") && strcmp(command, "tree")) ||
	    !mount_point == !(phys && size)) {
		print_usage(argv[0]);
		return 1;
	}
	if (mount_point ? open_mount(mount_point) : open_phys(phys, size))
		return 1;
	if (check_super() < 0)
		return 1;
	return strcmp(command, "tree") ? cmd_status() : cmd_tree();
}
