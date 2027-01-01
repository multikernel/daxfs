// SPDX-License-Identifier: GPL-2.0
/*
 * Have two mounts of a region change the same files at the same time.
 *
 * Usage: test_peers MOUNTPOINT PEER
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#define RECORDS		4000
#define RECORD_SIZE	137
#define BLOCKS		3000
#define BLOCK_SIZE	1000
#define LOCK_ROUNDS	1000
#define MAP_ROUNDS	200000
#define CHURN_ROUNDS	3000
#define CHURN_NAMES	8
#define TRUNCATE_ROUNDS	2000
#define TRUNCATE_SIZE	(3 * 4096 + 100)

static const char *mounts[2];

static void die(const char *what)
{
	perror(what);
	exit(2);
}

static int open_at(int side, const char *name, int flags)
{
	char path[4096];
	int fd;

	snprintf(path, sizeof(path), "%s/%s", mounts[side], name);
	fd = open(path, flags, 0644);
	if (fd < 0)
		die(path);
	return fd;
}

static void remove_at(int side, const char *name)
{
	char path[4096];

	snprintf(path, sizeof(path), "%s/%s", mounts[side], name);
	if (remove(path))
		die(path);
}

/* Run @fn in two processes, one for each mount */
static int run_both(void (*fn)(int side))
{
	pid_t pids[2];
	int side, status, ret = 0;

	for (side = 0; side < 2; side++) {
		pids[side] = fork();
		if (pids[side] < 0)
			die("fork");
		if (!pids[side]) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			fn(side);
			exit(0);
		}
	}
	for (side = 0; side < 2; side++)
		if (waitpid(pids[side], &status, 0) < 0 || status)
			ret = 1;
	return ret;
}

static void append_records(int side)
{
	int fd = open_at(side, "append", O_WRONLY | O_APPEND), i;
	char record[RECORD_SIZE + 1];

	for (i = 0; i < RECORDS; i++) {
		snprintf(record, sizeof(record), "%d %-*d\n", side,
			 RECORD_SIZE - 3, i);
		if (write(fd, record, RECORD_SIZE) != RECORD_SIZE)
			die("append");
	}
	close(fd);
}

static int test_append(void)
{
	int fd, side, i, next[2] = { 0, 0 }, wrong = 0, count = 0;
	char record[RECORD_SIZE + 1] = "";
	struct stat st;

	close(open_at(0, "append", O_CREAT | O_TRUNC | O_WRONLY));
	if (run_both(append_records))
		return 1;
	fd = open_at(1, "append", O_RDONLY);
	if (fstat(fd, &st))
		die("fstat");
	while (read(fd, record, RECORD_SIZE) == RECORD_SIZE) {
		count++;
		if (sscanf(record, "%d %d", &side, &i) != 2 || side < 0 ||
		    side > 1 || i != next[side]++ ||
		    record[RECORD_SIZE - 1] != '\n')
			wrong++;
	}
	close(fd);
	remove_at(0, "append");
	printf("append: %d records, %d wrong, size %lld\n", count, wrong,
	       (long long)st.st_size);
	return wrong || count != 2 * RECORDS ||
	       st.st_size != 2LL * RECORDS * RECORD_SIZE;
}

static void extend_file(int side)
{
	int fd = open_at(side, "extend", O_WRONLY), i;
	char block[BLOCK_SIZE];

	for (i = side; i < BLOCKS; i += 2) {
		memset(block, 1 + i % 255, sizeof(block));
		if (pwrite(fd, block, sizeof(block), (off_t)i * BLOCK_SIZE) !=
		    BLOCK_SIZE)
			die("extend");
	}
	close(fd);
}

static int test_extend(void)
{
	unsigned char block[BLOCK_SIZE];
	int fd, i, j, wrong = 0;
	struct stat st;

	close(open_at(0, "extend", O_CREAT | O_TRUNC | O_WRONLY));
	if (run_both(extend_file))
		return 1;
	fd = open_at(0, "extend", O_RDONLY);
	if (fstat(fd, &st))
		die("fstat");
	for (i = 0; i < BLOCKS; i++) {
		if (read(fd, block, sizeof(block)) != BLOCK_SIZE) {
			wrong++;
			continue;
		}
		for (j = 0; j < BLOCK_SIZE; j++)
			if (block[j] != 1 + i % 255)
				break;
		wrong += j != BLOCK_SIZE;
	}
	close(fd);
	remove_at(1, "extend");
	printf("extend: %d of %d blocks wrong, size %lld\n", wrong, BLOCKS,
	       (long long)st.st_size);
	return wrong || st.st_size != (off_t)BLOCKS * BLOCK_SIZE;
}

/* One side cuts the file short and extends it, what it cut must not return */
static void truncate_or_read(int side)
{
	int fd = open_at(side, "truncate", O_RDWR), i;
	char *buf = malloc(TRUNCATE_SIZE);
	ssize_t n, j;

	if (!buf)
		die("malloc");
	for (i = 0; i < TRUNCATE_ROUNDS; i++) {
		if (!side) {
			memset(buf, 'x', TRUNCATE_SIZE);
			if (pwrite(fd, buf, TRUNCATE_SIZE, 0) != TRUNCATE_SIZE ||
			    ftruncate(fd, 10) || ftruncate(fd, TRUNCATE_SIZE))
				die("truncate");
			n = pread(fd, buf, TRUNCATE_SIZE, 0);
			if (n != TRUNCATE_SIZE)
				die("read after truncate");
			for (j = 10; j < n; j++) {
				if (!buf[j])
					continue;
				fprintf(stderr, "old data at %zd\n", j);
				exit(1);
			}
			continue;
		}
		n = pread(fd, buf, TRUNCATE_SIZE, 0);
		for (j = 0; j < n; j++) {
			if (!buf[j] || buf[j] == 'x')
				continue;
			fprintf(stderr, "read %#x at %zd\n", buf[j], j);
			exit(1);
		}
	}
	close(fd);
	free(buf);
}

static int test_truncate(void)
{
	int ret;

	close(open_at(0, "truncate", O_CREAT | O_TRUNC | O_WRONLY));
	ret = run_both(truncate_or_read);
	remove_at(0, "truncate");
	printf("truncate: %s\n", ret ? "failed" : "ok");
	return ret;
}

static void count_locked(int side)
{
	int fd = open_at(side, "flock", O_RDWR), i;
	long value;

	for (i = 0; i < LOCK_ROUNDS; i++) {
		if (flock(fd, LOCK_EX))
			die("flock");
		if (pread(fd, &value, sizeof(value), 0) != sizeof(value))
			die("read counter");
		value++;
		if (pwrite(fd, &value, sizeof(value), 0) != sizeof(value))
			die("write counter");
		if (flock(fd, LOCK_UN))
			die("unlock");
	}
	close(fd);
}

static int test_flock(void)
{
	int fd = open_at(0, "flock", O_CREAT | O_TRUNC | O_RDWR);
	int other = open_at(1, "flock", O_RDWR), wrong = 0;
	long value = 0;

	if (write(fd, &value, sizeof(value)) != sizeof(value))
		die("write counter");

	wrong += flock(fd, LOCK_SH) || flock(other, LOCK_SH | LOCK_NB);
	wrong += !flock(other, LOCK_EX | LOCK_NB) || errno != EWOULDBLOCK;
	flock(other, LOCK_UN);
	wrong += !!flock(fd, LOCK_EX | LOCK_NB);
	wrong += !flock(other, LOCK_SH | LOCK_NB) || errno != EWOULDBLOCK;
	close(fd);
	wrong += !!flock(other, LOCK_EX | LOCK_NB);
	flock(other, LOCK_UN);

	if (run_both(count_locked))
		return 1;
	if (pread(other, &value, sizeof(value), 0) != sizeof(value))
		die("read counter");
	close(other);
	remove_at(0, "flock");
	printf("flock: counted %ld of %d, %d wrong answers\n", value,
	       2 * LOCK_ROUNDS, wrong);
	return wrong || value != 2 * LOCK_ROUNDS;
}

static void count_mapped(int side)
{
	int fd = open_at(side, "map", O_RDWR), i;
	long *counter = mmap(NULL, sizeof(*counter), PROT_READ | PROT_WRITE,
			     MAP_SHARED, fd, 0);

	if (counter == MAP_FAILED)
		die("mmap");
	for (i = 0; i < MAP_ROUNDS; i++)
		__atomic_add_fetch(counter, 1, __ATOMIC_RELAXED);
	close(fd);
}

static int test_map(void)
{
	int fd = open_at(0, "map", O_CREAT | O_TRUNC | O_RDWR);
	long value = 0;

	if (ftruncate(fd, sizeof(value)))
		die("ftruncate");
	if (run_both(count_mapped))
		return 1;
	if (pread(fd, &value, sizeof(value), 0) != sizeof(value))
		die("read counter");
	close(fd);
	remove_at(1, "map");
	printf("map: counted %ld of %d\n", value, 2 * MAP_ROUNDS);
	return value != 2 * MAP_ROUNDS;
}

/* Errors are fine as long as they say that the other side was faster */
static void expect(int ret, const char *what)
{
	if (ret < 0 && errno != ENOENT && errno != EEXIST &&
	    errno != ENOTEMPTY && errno != ESTALE && errno != EISDIR &&
	    errno != ENOTDIR)
		die(what);
}

static void churn(int side)
{
	char a[64], b[64], dir[4096];
	int i, fd;

	snprintf(dir, sizeof(dir), "%s/churn", mounts[side]);
	if (chdir(dir))
		die(dir);
	srand(side + 1);
	for (i = 0; i < CHURN_ROUNDS; i++) {
		snprintf(a, sizeof(a), "d%d/f%d", rand() % 2,
			 rand() % CHURN_NAMES);
		snprintf(b, sizeof(b), "d%d/f%d", rand() % 2,
			 rand() % CHURN_NAMES);
		switch (rand() % 5) {
		case 0:
		case 1:
			fd = open(a, O_CREAT | O_WRONLY, 0644);
			expect(fd, "create");
			if (fd >= 0) {
				if (write(fd, a, strlen(a)) < 0)
					die("write");
				close(fd);
			}
			break;
		case 2:
			expect(rename(a, b), "rename");
			break;
		case 3:
			expect(unlink(a), "unlink");
			break;
		case 4:
			a[2] = '\0';
			expect(rmdir(a), "rmdir");
			expect(mkdir(a, 0755), "mkdir");
			break;
		}
	}
}

/* Everything that is listed must be there, in both mounts */
static int test_churn(void)
{
	char path[2][8192];
	struct stat st[2];
	struct dirent *de;
	int d, side, files = 0, wrong = 0;
	DIR *dir;

	snprintf(path[0], sizeof(path[0]), "%s/churn", mounts[0]);
	if (mkdir(path[0], 0755))
		die(path[0]);
	if (run_both(churn))
		return 1;

	for (d = 0; d < 2; d++) {
		snprintf(path[0], sizeof(path[0]), "%s/churn/d%d", mounts[0], d);
		dir = opendir(path[0]);
		if (!dir && errno == ENOENT)
			continue;
		if (!dir)
			die(path[0]);
		while ((de = readdir(dir))) {
			if (de->d_name[0] == '.')
				continue;
			files++;
			for (side = 0; side < 2; side++) {
				snprintf(path[side], sizeof(path[side]),
					 "%s/churn/d%d/%s", mounts[side], d,
					 de->d_name);
				if (stat(path[side], &st[side]) ||
				    st[side].st_nlink != 1 ||
				    st[side].st_ino != de->d_ino)
					wrong++;
			}
		}
		closedir(dir);
	}
	printf("churn: %d files left, %d wrong\n", files, wrong);
	return wrong != 0;
}

int main(int argc, char **argv)
{
	int ret = 0;

	if (argc != 3) {
		fprintf(stderr, "Usage: %s MOUNTPOINT PEER\n", argv[0]);
		return 2;
	}
	mounts[0] = argv[1];
	mounts[1] = argv[2];
	setvbuf(stdout, NULL, _IONBF, 0);

	ret |= test_append();
	ret |= test_extend();
	ret |= test_truncate();
	ret |= test_flock();
	ret |= test_map();
	ret |= test_churn();
	return ret;
}
