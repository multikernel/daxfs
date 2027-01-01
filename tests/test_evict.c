// SPDX-License-Identifier: GPL-2.0
/*
 * Check that pages nobody uses any more make room for others.
 *
 * Usage: test_evict OLD NEW
 *
 * Reads OLD, then NEW, which must be several times as large as the page cache.
 * Nothing of OLD may be left then. Neither may be in use elsewhere.
 */
#include <endian.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "peer.h"

static char *region;

/* Returns the inode number */
static uint64_t read_all(const char *path)
{
	static char buf[1 << 16];
	int fd = open(path, O_RDONLY);
	struct stat st;
	ssize_t ret;

	if (fd < 0 || fstat(fd, &st))
		die(path);
	while ((ret = read(fd, buf, sizeof(buf))) > 0)
		;
	if (ret < 0)
		die(path);
	close(fd);
	return st.st_ino;
}

static unsigned int cached_pages(uint64_t ino)
{
	const struct daxfs_super *super = (void *)region;
	const struct daxfs_set *sets = (void *)(region +
						le64toh(super->set_offset));
	unsigned int count = 0, i, j;

	for (i = 0; i < le32toh(super->set_count); i++)
		for (j = 0; j < DAXFS_SET_SLOTS; j++) {
			const struct daxfs_slot *s = &sets[i].slots[j];

			count += DAXFS_SLOT_STATE(le64toh(s->state)) ==
				 DAXFS_SLOT_VALID &&
				 DAXFS_TAG_INO(le64toh(s->tag)) == ino;
		}
	return count;
}

int main(int argc, char **argv)
{
	unsigned int before, after;
	int fd, dmabuf;
	uint64_t ino;
	off_t size;

	if (argc != 3) {
		fprintf(stderr, "Usage: %s OLD NEW\n", argv[0]);
		return 2;
	}
	fd = open(argv[1], O_RDONLY);
	dmabuf = fd < 0 ? -1 : ioctl(fd, DAXFS_IOC_GET_DMABUF);
	size = dmabuf < 0 ? -1 : lseek(dmabuf, 0, SEEK_END);
	if (size < 0)
		die(argv[1]);
	region = mmap(NULL, size, PROT_READ, MAP_SHARED, dmabuf, 0);
	if (region == MAP_FAILED)
		die("mmap");

	ino = read_all(argv[1]);
	before = cached_pages(ino);
	read_all(argv[2]);
	after = cached_pages(ino);

	printf("%u pages cached, %u left after reading other data\n", before,
	       after);
	return !before || after;
}
