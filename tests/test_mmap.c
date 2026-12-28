// SPDX-License-Identifier: GPL-2.0
/*
 * DAXFS mmap test suite
 *
 * Tests mmap functionality for DAX filesystems including:
 * - Basic read/write via mmap
 * - MAP_SHARED coherency with read()/write()
 * - Multiple mappings
 * - Truncate with active mappings
 * - Fork with shared mappings
 * - MAP_PRIVATE page cache sharing and coherency with write()
 * - MAP_SHARED writes to a page first faulted in by a read
 *
 * Usage: ./test_mmap <mountpoint> [base-file]
 *
 * base-file names a file of at least one page in the base image; the tests
 * of base image data need it. On a writable image they overwrite its first
 * byte. On a read-only one, only the test of page cache sharing runs, as
 * images with a shared page cache, which are writable, do not share pages.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <errno.h>

static const char *mountpoint;
static const char *base_file;
static int tests_run = 0;
static int tests_passed = 0;

#define TEST_FILE "mmap_test_file"
static long PAGE_SIZE;

#define TEST_START(name) do { \
	printf("  TEST: %s ... ", name); \
	fflush(stdout); \
	tests_run++; \
} while (0)

#define TEST_PASS() do { \
	printf("PASS\n"); \
	tests_passed++; \
} while (0)

#define TEST_FAIL(fmt, ...) do { \
	printf("FAIL: " fmt "\n", ##__VA_ARGS__); \
} while (0)

static char *test_path(char *buf, size_t len, const char *filename)
{
	snprintf(buf, len, "%s/%s", mountpoint, filename);
	return buf;
}

static void cleanup_file(const char *filename)
{
	char path[256];
	test_path(path, sizeof(path), filename);
	unlink(path);
}

/*
 * Test 1: Basic mmap write and read back
 */
static void test_basic_mmap_write_read(void)
{
	char path[256];
	int fd;
	char *map;
	const char *test_data = "Hello, DAXFS mmap!";
	size_t len = strlen(test_data);

	TEST_START("basic mmap write and read");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	/* Extend file to one page */
	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write via mmap */
	memcpy(map, test_data, len);

	/* Read back via mmap */
	if (memcmp(map, test_data, len) != 0) {
		TEST_FAIL("mmap read mismatch");
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 2: mmap write visible via read()
 */
static void test_mmap_write_read_syscall(void)
{
	char path[256];
	int fd;
	char *map;
	char buf[64];
	const char *test_data = "mmap_to_read";
	size_t len = strlen(test_data);

	TEST_START("mmap write visible via read()");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write via mmap */
	memcpy(map, test_data, len);
	msync(map, PAGE_SIZE, MS_SYNC);

	/* Read via syscall */
	if (lseek(fd, 0, SEEK_SET) < 0) {
		TEST_FAIL("lseek: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	memset(buf, 0, sizeof(buf));
	if (read(fd, buf, len) != (ssize_t)len) {
		TEST_FAIL("read: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	if (memcmp(buf, test_data, len) != 0) {
		TEST_FAIL("data mismatch: got '%s', expected '%s'", buf, test_data);
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 3: write() visible via mmap
 */
static void test_write_syscall_mmap_read(void)
{
	char path[256];
	int fd;
	char *map;
	const char *test_data = "write_to_mmap";
	size_t len = strlen(test_data);

	TEST_START("write() visible via mmap");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write via syscall */
	if (lseek(fd, 0, SEEK_SET) < 0) {
		TEST_FAIL("lseek: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	if (write(fd, test_data, len) != (ssize_t)len) {
		TEST_FAIL("write: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	/* Read via mmap */
	if (memcmp(map, test_data, len) != 0) {
		TEST_FAIL("data mismatch");
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 4: Multiple mappings of same file
 */
static void test_multiple_mappings(void)
{
	char path[256];
	int fd;
	char *map1, *map2;
	const char *test_data = "multi_map";
	size_t len = strlen(test_data);

	TEST_START("multiple mappings coherency");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map1 = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map1 == MAP_FAILED) {
		TEST_FAIL("mmap1: %s", strerror(errno));
		close(fd);
		return;
	}

	map2 = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map2 == MAP_FAILED) {
		TEST_FAIL("mmap2: %s", strerror(errno));
		munmap(map1, PAGE_SIZE);
		close(fd);
		return;
	}

	/* Write via map1 */
	memcpy(map1, test_data, len);

	/* Read via map2 - should see the write immediately */
	if (memcmp(map2, test_data, len) != 0) {
		TEST_FAIL("map2 doesn't see map1 write");
		munmap(map1, PAGE_SIZE);
		munmap(map2, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map1, PAGE_SIZE);
	munmap(map2, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 5: mmap with offset
 */
static void test_mmap_offset(void)
{
	char path[256];
	int fd;
	char *map;
	const char *test_data = "offset_test";
	size_t len = strlen(test_data);

	TEST_START("mmap with non-zero offset");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	/* Create 2-page file */
	if (ftruncate(fd, PAGE_SIZE * 2) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Map second page */
	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, PAGE_SIZE);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write via mmap */
	memcpy(map, test_data, len);
	msync(map, PAGE_SIZE, MS_SYNC);

	/* Read via syscall from offset */
	char buf[64];
	if (pread(fd, buf, len, PAGE_SIZE) != (ssize_t)len) {
		TEST_FAIL("pread: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	if (memcmp(buf, test_data, len) != 0) {
		TEST_FAIL("data mismatch at offset");
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 6: Fork with shared mapping
 */
static void test_fork_shared_mapping(void)
{
	char path[256];
	int fd;
	char *map;
	pid_t pid;
	int status;

	TEST_START("fork with MAP_SHARED");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Initialize */
	map[0] = 'P';  /* Parent marker */

	pid = fork();
	if (pid < 0) {
		TEST_FAIL("fork: %s", strerror(errno));
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	if (pid == 0) {
		/* Child: verify parent's write, then write our own */
		if (map[0] != 'P') {
			_exit(1);
		}
		map[1] = 'C';  /* Child marker */
		msync(map, PAGE_SIZE, MS_SYNC);
		_exit(0);
	}

	/* Parent: wait for child */
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		TEST_FAIL("child failed");
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	/* Verify child's write */
	if (map[1] != 'C') {
		TEST_FAIL("child write not visible: got '%c'", map[1]);
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 7: MAP_PRIVATE (copy-on-write)
 */
static void test_map_private(void)
{
	char path[256];
	int fd;
	char *map_shared, *map_private;
	const char *orig = "original";
	const char *modified = "modified";

	TEST_START("MAP_PRIVATE copy-on-write");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write initial data */
	if (write(fd, orig, strlen(orig)) < 0) {
		TEST_FAIL("write: %s", strerror(errno));
		close(fd);
		return;
	}

	map_shared = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
	if (map_shared == MAP_FAILED) {
		TEST_FAIL("mmap shared: %s", strerror(errno));
		close(fd);
		return;
	}

	map_private = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (map_private == MAP_FAILED) {
		TEST_FAIL("mmap private: %s", strerror(errno));
		munmap(map_shared, PAGE_SIZE);
		close(fd);
		return;
	}

	/* Modify private mapping */
	memcpy(map_private, modified, strlen(modified));

	/* Shared mapping should still see original */
	if (memcmp(map_shared, orig, strlen(orig)) != 0) {
		TEST_FAIL("shared mapping was modified");
		munmap(map_shared, PAGE_SIZE);
		munmap(map_private, PAGE_SIZE);
		close(fd);
		return;
	}

	/* Private mapping should see modified */
	if (memcmp(map_private, modified, strlen(modified)) != 0) {
		TEST_FAIL("private mapping not modified");
		munmap(map_shared, PAGE_SIZE);
		munmap(map_private, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map_shared, PAGE_SIZE);
	munmap(map_private, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 8: Large file mmap (multiple pages)
 */
static void test_large_mmap(void)
{
	char path[256];
	int fd;
	char *map;
	size_t size = PAGE_SIZE * 16;  /* 64KB */
	size_t i;

	TEST_START("large file mmap (64KB)");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, size) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Write pattern to each page */
	for (i = 0; i < size; i += PAGE_SIZE) {
		map[i] = (char)(i / PAGE_SIZE);
	}

	msync(map, size, MS_SYNC);

	/* Verify pattern */
	for (i = 0; i < size; i += PAGE_SIZE) {
		if (map[i] != (char)(i / PAGE_SIZE)) {
			TEST_FAIL("pattern mismatch at offset %zu", i);
			munmap(map, size);
			close(fd);
			return;
		}
	}

	munmap(map, size);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 9: mmap read-only
 */
static void test_mmap_readonly(void)
{
	char path[256];
	int fd;
	char *map;
	const char *test_data = "readonly";

	TEST_START("mmap PROT_READ only");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (write(fd, test_data, strlen(test_data)) < 0) {
		TEST_FAIL("write: %s", strerror(errno));
		close(fd);
		return;
	}
	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	/* Verify can read */
	if (memcmp(map, test_data, strlen(test_data)) != 0) {
		TEST_FAIL("read mismatch");
		munmap(map, PAGE_SIZE);
		close(fd);
		return;
	}

	munmap(map, PAGE_SIZE);
	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

/*
 * Test 10: Reopen file and verify mmap data persisted
 */
static void test_mmap_persistence(void)
{
	char path[256];
	int fd;
	char *map;
	const char *test_data = "persistent_data";
	size_t len = strlen(test_data);
	char buf[64];

	TEST_START("mmap data persistence after close/reopen");
	test_path(path, sizeof(path), TEST_FILE);

	/* Create and write via mmap */
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		close(fd);
		return;
	}

	map = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		close(fd);
		return;
	}

	memcpy(map, test_data, len);
	msync(map, PAGE_SIZE, MS_SYNC);
	munmap(map, PAGE_SIZE);
	close(fd);

	/* Reopen and verify via read() */
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		TEST_FAIL("reopen: %s", strerror(errno));
		return;
	}

	memset(buf, 0, sizeof(buf));
	if (read(fd, buf, len) != (ssize_t)len) {
		TEST_FAIL("read: %s", strerror(errno));
		close(fd);
		return;
	}

	if (memcmp(buf, test_data, len) != 0) {
		TEST_FAIL("data not persisted: got '%s'", buf);
		close(fd);
		return;
	}

	close(fd);
	cleanup_file(TEST_FILE);
	TEST_PASS();
}

#define PM_PRESENT	(1ULL << 63)
#define PM_PFN_MASK	((1ULL << 55) - 1)
#define KPF_LRU		5

/* 0 if the page is not present, or its PFN is hidden (not root) */
static uint64_t vaddr_pfn(const void *addr)
{
	uint64_t entry = 0;
	int fd = open("/proc/self/pagemap", O_RDONLY);

	if (fd < 0)
		return 0;
	if (pread(fd, &entry, sizeof(entry),
		  (uintptr_t)addr / PAGE_SIZE * sizeof(entry)) != sizeof(entry))
		entry = 0;
	close(fd);
	return (entry & PM_PRESENT) ? entry & PM_PFN_MASK : 0;
}

static int pfn_on_lru(uint64_t pfn)
{
	uint64_t flags = 0;
	int fd = open("/proc/kpageflags", O_RDONLY);

	if (fd < 0)
		return -1;
	if (pread(fd, &flags, sizeof(flags), pfn * sizeof(flags)) != sizeof(flags))
		flags = 0;
	close(fd);
	return !!(flags & (1ULL << KPF_LRU));
}

/* Compaction first drains the per-CPU batches of pages bound for the LRU */
static int drain_lru(void)
{
	int fd = open("/proc/sys/vm/compact_memory", O_WRONLY);
	ssize_t ret;

	if (fd < 0)
		return -1;
	ret = write(fd, "1", 1);
	close(fd);
	return ret == 1 ? 0 : -1;
}

static int create_filled(const char *path, char c, size_t size)
{
	char *buf = malloc(size);
	int fd;

	if (!buf)
		return -1;
	memset(buf, c, size);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0 && write(fd, buf, size) != (ssize_t)size) {
		close(fd);
		fd = -1;
	}
	free(buf);
	return fd;
}

/*
 * Test 11: MAP_PRIVATE pages of base image data come from the page cache,
 * so all mappings share one page that reclaim and migration can move
 */
static void test_map_private_page_cache(void)
{
	char path[256];
	char *map1, *map2;
	uint64_t pfn1, pfn2;
	char c;
	int fd;

	TEST_START("MAP_PRIVATE read faults share a page cache page");
	test_path(path, sizeof(path), base_file);

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}
	if (pread(fd, &c, 1, PAGE_SIZE - 1) != 1) {
		TEST_FAIL("%s is shorter than a page", base_file);
		close(fd);
		return;
	}

	map1 = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	map2 = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map1 == MAP_FAILED || map2 == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out;
	}

	if (map1[PAGE_SIZE - 1] != c || map2[PAGE_SIZE - 1] != c) {
		TEST_FAIL("wrong data");
		goto out;
	}

	pfn1 = vaddr_pfn(map1);
	pfn2 = vaddr_pfn(map2);
	if (!pfn1 || !pfn2) {
		printf("SKIP (PFNs need root)\n");
		tests_run--;
		goto out;
	}
	if (pfn1 != pfn2) {
		TEST_FAIL("mappings got separate pages (pfn %#llx, %#llx)",
			  (unsigned long long)pfn1, (unsigned long long)pfn2);
		goto out;
	}
	if (drain_lru()) {
		TEST_FAIL("compact_memory: %s", strerror(errno));
		goto out;
	}
	/* Compaction may have moved it, which is as good */
	pfn1 = vaddr_pfn(map1);
	if (pfn_on_lru(pfn1) == 0) {
		TEST_FAIL("page %#llx is not on the LRU",
			  (unsigned long long)pfn1);
		goto out;
	}

	TEST_PASS();
out:
	if (map1 != MAP_FAILED)
		munmap(map1, PAGE_SIZE);
	if (map2 != MAP_FAILED)
		munmap(map2, PAGE_SIZE);
	close(fd);
}

/*
 * Test 12: write() reaches MAP_PRIVATE pages the mapping has not written,
 * in mappings made before and after it, for a file of the overlay and,
 * with base_file, for base image data the write moves to the overlay
 */
static void test_map_private_sees_write(const char *name)
{
	char path[256];
	char *old_map, *new_map = MAP_FAILED;
	char before;
	int fd;

	TEST_START(name ? "MAP_PRIVATE sees write() to base image data" :
			  "MAP_PRIVATE sees write()");
	test_path(path, sizeof(path), name ? name : TEST_FILE);

	fd = name ? open(path, O_RDWR) : create_filled(path, 'a', PAGE_SIZE);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}

	old_map = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	if (old_map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out;
	}
	before = old_map[0];
	if (pwrite(fd, before == 'b' ? "c" : "b", 1, 0) != 1) {
		TEST_FAIL("pwrite: %s", strerror(errno));
		goto out;
	}

	new_map = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	if (new_map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out;
	}
	if (new_map[0] == before) {
		TEST_FAIL("new mapping reads stale data");
		goto out;
	}
	if (old_map[0] == before) {
		TEST_FAIL("existing mapping reads stale data");
		goto out;
	}

	TEST_PASS();
out:
	if (old_map != MAP_FAILED)
		munmap(old_map, PAGE_SIZE);
	if (new_map != MAP_FAILED)
		munmap(new_map, PAGE_SIZE);
	close(fd);
	if (!name)
		cleanup_file(TEST_FILE);
}

/*
 * Test 13: a read fault on a hole maps a copy of the page, and a later
 * write through the mapping, writable from the start or made so by
 * mprotect(), must still reach the file
 */
static void test_shared_write_after_read(int use_mprotect)
{
	char path[256];
	char *map;
	char buf[8] = { 0 };
	int fd;

	TEST_START(use_mprotect ?
		   "MAP_SHARED write after read and mprotect() reaches file" :
		   "MAP_SHARED write after read reaches file");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}
	if (ftruncate(fd, PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		goto out_close;
	}

	map = mmap(NULL, PAGE_SIZE,
		   use_mprotect ? PROT_READ : PROT_READ | PROT_WRITE,
		   MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out_close;
	}

	if (map[0] != 0) {
		TEST_FAIL("hole reads %#x", map[0]);
		goto out_unmap;
	}
	if (use_mprotect &&
	    mprotect(map, PAGE_SIZE, PROT_READ | PROT_WRITE) < 0) {
		TEST_FAIL("mprotect: %s", strerror(errno));
		goto out_unmap;
	}
	memcpy(map, "written", 7);

	if (pread(fd, buf, 7, 0) != 7) {
		TEST_FAIL("pread: %s", strerror(errno));
		goto out_unmap;
	}
	if (memcmp(buf, "written", 7) != 0) {
		TEST_FAIL("read() does not see the write");
		goto out_unmap;
	}

	munmap(map, PAGE_SIZE);
	map = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out_close;
	}
	if (memcmp(map, "written", 7) != 0) {
		TEST_FAIL("a new mapping does not see the write");
		goto out_unmap;
	}

	TEST_PASS();
out_unmap:
	munmap(map, PAGE_SIZE);
out_close:
	close(fd);
	cleanup_file(TEST_FILE);
}

/*
 * Test 16: a mapping that has read a page must see what is written to it
 * through another mapping
 */
static void test_shared_sees_shared_write(const char *name)
{
	char path[256];
	volatile char *reader, *writer;
	char old;
	int fd;

	TEST_START(name ? "MAP_SHARED sees write to other mapping (base)" :
			  "MAP_SHARED sees write to other mapping (hole)");
	test_path(path, sizeof(path), name ? name : TEST_FILE);

	fd = open(path, O_RDWR | (name ? 0 : O_CREAT | O_TRUNC), 0644);
	if (fd < 0) {
		TEST_FAIL("open: %s", strerror(errno));
		return;
	}
	if (!name && ftruncate(fd, 2 * PAGE_SIZE) < 0) {
		TEST_FAIL("ftruncate: %s", strerror(errno));
		goto out_close;
	}

	/* Other tests write to the first page of the base file */
	reader = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd,
		      PAGE_SIZE);
	writer = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		      PAGE_SIZE);
	if (reader == MAP_FAILED || writer == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out_close;
	}

	old = reader[0];
	writer[0] = old + 1;
	if (reader[0] == (char)(old + 1))
		TEST_PASS();
	else
		TEST_FAIL("still reads %#x", reader[0]);

	munmap((void *)reader, PAGE_SIZE);
	munmap((void *)writer, PAGE_SIZE);
out_close:
	close(fd);
	if (!name)
		cleanup_file(TEST_FILE);
}

/*
 * Test 17: the same while the pages are read for the first time. A stale
 * page that is mapped after the write would stay for good.
 */
#define RACE_PAGES	4096

/* Wait until the other side is at page @i too */
static void race_meet(volatile int *mine, volatile int *other, int i)
{
	__atomic_store_n(mine, i, __ATOMIC_SEQ_CST);
	while (__atomic_load_n(other, __ATOMIC_SEQ_CST) < i)
		;
}

static void test_shared_write_races_read(void)
{
	size_t size = RACE_PAGES * PAGE_SIZE;
	volatile char *reader, *writer;
	volatile int *at;
	int i, fd, stale = 0;
	char path[256];
	pid_t pid;

	TEST_START("MAP_SHARED sees write that races with the first read");
	test_path(path, sizeof(path), TEST_FILE);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || ftruncate(fd, size) < 0) {
		TEST_FAIL("create: %s", strerror(errno));
		return;
	}
	reader = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
	writer = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	at = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (reader == MAP_FAILED || writer == MAP_FAILED || at == MAP_FAILED) {
		TEST_FAIL("mmap: %s", strerror(errno));
		goto out;
	}
	at[0] = at[1] = -1;

	pid = fork();
	if (pid < 0) {
		TEST_FAIL("fork: %s", strerror(errno));
		goto out;
	}
	if (pid == 0) {
		for (i = 0; i < RACE_PAGES; i++) {
			race_meet(&at[0], &at[1], i);
			writer[i * PAGE_SIZE] = 1;
		}
		/* No faults here, so nothing gets to fix a stale page */
		race_meet(&at[0], &at[1], RACE_PAGES);
		for (i = 0; i < RACE_PAGES; i++)
			writer[i * PAGE_SIZE] = 2;
		_exit(0);
	}
	for (i = 0; i < RACE_PAGES; i++) {
		race_meet(&at[1], &at[0], i);
		(void)reader[i * PAGE_SIZE];
	}
	race_meet(&at[1], &at[0], RACE_PAGES);
	waitpid(pid, NULL, 0);

	for (i = 0; i < RACE_PAGES; i++)
		stale += reader[i * PAGE_SIZE] != 2;
	if (stale)
		TEST_FAIL("%d of %d pages are stale", stale, RACE_PAGES);
	else
		TEST_PASS();
out:
	close(fd);
	cleanup_file(TEST_FILE);
}

static void run_writable_tests(void)
{
	test_basic_mmap_write_read();
	test_mmap_write_read_syscall();
	test_write_syscall_mmap_read();
	test_multiple_mappings();
	test_mmap_offset();
	test_fork_shared_mapping();
	test_map_private();
	test_large_mmap();
	test_mmap_readonly();
	test_mmap_persistence();
	test_map_private_sees_write(NULL);
	test_shared_write_after_read(0);
	test_shared_write_after_read(1);
	test_shared_sees_shared_write(NULL);
	test_shared_write_races_read();
	if (base_file) {
		test_map_private_sees_write(base_file);
		test_shared_sees_shared_write(base_file);
	}
}

int main(int argc, char *argv[])
{
	if (argc != 2 && argc != 3) {
		fprintf(stderr, "Usage: %s <mountpoint> [base-file]\n", argv[0]);
		return 1;
	}
	mountpoint = argv[1];
	base_file = argc == 3 ? argv[2] : NULL;
	PAGE_SIZE = sysconf(_SC_PAGESIZE);

	printf("DAXFS mmap test suite\n");
	printf("Mountpoint: %s\n\n", mountpoint);

	/* Verify mountpoint exists */
	struct stat st;
	if (stat(mountpoint, &st) < 0 || !S_ISDIR(st.st_mode)) {
		fprintf(stderr, "Error: %s is not a valid directory\n", mountpoint);
		return 1;
	}

	struct statvfs vfs;
	if (statvfs(mountpoint, &vfs) < 0) {
		perror("statvfs");
		return 1;
	}

	if (vfs.f_flag & ST_RDONLY) {
		if (!base_file) {
			fprintf(stderr, "Error: a read-only image needs a base-file\n");
			return 1;
		}
		test_map_private_page_cache();
	} else {
		run_writable_tests();
	}

	printf("\n========================================\n");
	printf("Results: %d/%d tests passed\n", tests_passed, tests_run);

	return (tests_passed == tests_run) ? 0 : 1;
}
