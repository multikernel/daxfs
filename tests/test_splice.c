// SPDX-License-Identifier: GPL-2.0
/*
 * Check splice(2), sendfile(2), and partial-write accounting on -ENOSPC.
 *
 * Usage:
 *   test_splice splice MOUNTPOINT
 *   test_splice enospc-write FILE
 *   test_splice enospc-splice FILE
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPLICE_SIZE	(64 * 1024 + 137)
#define ENOSPC_TRY_SIZE	(2 * 1024 * 1024)
#define SPLICE_CHUNK	(256 * 1024)
#define NUM_CHUNKS	5

static void die(const char *what)
{
	perror(what);
	exit(2);
}

static void fill_pattern(unsigned char *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = (unsigned char)(((i >> 12) * 37 + (i & 0xff) * 13) ^ 0x5a);
}

static int verify_file(int fd, const unsigned char *expect, size_t len)
{
	unsigned char *got = malloc(len);
	size_t off = 0;

	if (!got)
		die("malloc");
	while (off < len) {
		ssize_t n = pread(fd, got + off, len - off, (off_t)off);

		if (n <= 0)
			die("pread");
		off += (size_t)n;
	}
	if (memcmp(got, expect, len) != 0) {
		size_t i;

		for (i = 0; i < len; i++) {
			if (got[i] != expect[i]) {
				fprintf(stderr,
					"data mismatch at byte %zu: got 0x%02x want 0x%02x\n",
					i, got[i], expect[i]);
				break;
			}
		}
		free(got);
		return 1;
	}
	free(got);
	return 0;
}

static pid_t spawn_pipe_writer(int pfd[2], const unsigned char *buf, size_t len)
{
	pid_t pid = fork();

	if (pid < 0)
		die("fork");
	if (pid == 0) {
		size_t off = 0;

		signal(SIGPIPE, SIG_IGN);
		close(pfd[0]);
		while (off < len) {
			ssize_t n = write(pfd[1], buf + off, len - off);

			if (n <= 0)
				break;
			off += (size_t)n;
		}
		close(pfd[1]);
		_exit(0);
	}
	close(pfd[1]);
	return pid;
}

static int test_splice_and_sendfile(const char *mnt)
{
	static const size_t chunks[NUM_CHUNKS] = {
		1000, 4096, 16384, 7777, 65536
	};
	unsigned char *buf = malloc(SPLICE_SIZE);
	char src_path[4096], dst_path[4096];
	int pfd[2], fd, dst_fd, status;
	size_t total = 0, step = 0;
	struct stat st;
	off_t off;
	pid_t pid;

	if (!buf)
		die("malloc");
	fill_pattern(buf, SPLICE_SIZE);

	snprintf(src_path, sizeof(src_path), "%s/spliced.bin", mnt);
	snprintf(dst_path, sizeof(dst_path), "%s/sent.bin", mnt);

	if (pipe(pfd) < 0)
		die("pipe");
	pid = spawn_pipe_writer(pfd, buf, SPLICE_SIZE);

	fd = open(src_path, O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (fd < 0)
		die(src_path);

	while (total < SPLICE_SIZE) {
		size_t want = chunks[step % NUM_CHUNKS];
		ssize_t n;

		if (want > SPLICE_SIZE - total)
			want = SPLICE_SIZE - total;
		n = splice(pfd[0], NULL, fd, NULL, want, 0);
		if (n <= 0)
			die("splice");
		total += (size_t)n;
		step++;
	}
	close(pfd[0]);
	waitpid(pid, &status, 0);

	off = lseek(fd, 0, SEEK_CUR);
	if (fstat(fd, &st) < 0)
		die("fstat");
	if (off != SPLICE_SIZE || st.st_size != SPLICE_SIZE) {
		fprintf(stderr, "splice size/pos mismatch: pos=%lld size=%lld want=%d\n",
			(long long)off, (long long)st.st_size, SPLICE_SIZE);
		return 1;
	}
	if (verify_file(fd, buf, SPLICE_SIZE))
		return 1;

	/* Also verify sendfile(2) between two daxfs files */
	dst_fd = open(dst_path, O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (dst_fd < 0)
		die(dst_path);
	off = 0;
	while ((size_t)off < SPLICE_SIZE) {
		ssize_t n = sendfile(dst_fd, fd, &off, SPLICE_SIZE - (size_t)off);

		if (n <= 0)
			die("sendfile");
	}
	if (fstat(dst_fd, &st) < 0)
		die("fstat");
	if (st.st_size != SPLICE_SIZE || verify_file(dst_fd, buf, SPLICE_SIZE)) {
		fprintf(stderr, "sendfile verification failed (size=%lld)\n",
			(long long)st.st_size);
		return 1;
	}

	close(dst_fd);
	close(fd);
	unlink(dst_path);
	unlink(src_path);
	free(buf);
	return 0;
}

static int test_enospc_write(const char *path)
{
	unsigned char *buf = malloc(ENOSPC_TRY_SIZE);
	size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
	struct stat st;
	ssize_t n, ret;
	off_t off;
	int fd;

	if (!buf)
		die("malloc");
	fill_pattern(buf, ENOSPC_TRY_SIZE);

	fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (fd < 0)
		die(path);

	n = write(fd, buf, ENOSPC_TRY_SIZE);
	if (n <= 0 || (size_t)n >= ENOSPC_TRY_SIZE) {
		fprintf(stderr, "expected partial write before ENOSPC, got %zd (errno=%d)\n",
			n, errno);
		return 1;
	}

	off = lseek(fd, 0, SEEK_CUR);
	if (fstat(fd, &st) < 0)
		die("fstat");
	if (off != n || st.st_size != n) {
		fprintf(stderr, "partial write accounting mismatch: ret=%zd pos=%lld size=%lld\n",
			n, (long long)off, (long long)st.st_size);
		return 1;
	}

	errno = 0;
	ret = write(fd, buf, page_size);
	if (ret != -1 || errno != ENOSPC) {
		fprintf(stderr, "follow-up write expected -1/ENOSPC, got %zd (errno=%d)\n",
			ret, errno);
		return 1;
	}

	off = lseek(fd, 0, SEEK_CUR);
	if (fstat(fd, &st) < 0)
		die("fstat");
	if (off != n || st.st_size != n) {
		fprintf(stderr, "post-ENOSPC size/pos drifted: pos=%lld size=%lld want=%zd\n",
			(long long)off, (long long)st.st_size, n);
		return 1;
	}

	if (verify_file(fd, buf, (size_t)n))
		return 1;

	close(fd);
	free(buf);
	printf("%zd\n", n);
	return 0;
}

static int test_enospc_splice(const char *path)
{
	unsigned char *buf = malloc(ENOSPC_TRY_SIZE);
	int pfd[2], fd, status, hit_enospc = 0;
	size_t total = 0;
	struct stat st;
	off_t off;
	pid_t pid;

	if (!buf)
		die("malloc");
	fill_pattern(buf, ENOSPC_TRY_SIZE);

	if (pipe(pfd) < 0)
		die("pipe");
	pid = spawn_pipe_writer(pfd, buf, ENOSPC_TRY_SIZE);

	fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (fd < 0)
		die(path);

	while (total < ENOSPC_TRY_SIZE) {
		size_t want = ENOSPC_TRY_SIZE - total;
		ssize_t n;

		if (want > SPLICE_CHUNK)
			want = SPLICE_CHUNK;
		errno = 0;
		n = splice(pfd[0], NULL, fd, NULL, want, 0);
		if (n < 0) {
			if (errno == ENOSPC)
				hit_enospc = 1;
			else
				die("splice");
			break;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}

	close(pfd[0]);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);

	if (!hit_enospc || total == 0 || total >= ENOSPC_TRY_SIZE) {
		fprintf(stderr, "expected partial splice then ENOSPC: total=%zu hit_enospc=%d\n",
			total, hit_enospc);
		return 1;
	}

	off = lseek(fd, 0, SEEK_CUR);
	if (fstat(fd, &st) < 0)
		die("fstat");
	if (off != (off_t)total || st.st_size != (off_t)total) {
		fprintf(stderr, "splice ENOSPC accounting mismatch: total=%zu pos=%lld size=%lld\n",
			total, (long long)off, (long long)st.st_size);
		return 1;
	}

	if (verify_file(fd, buf, total))
		return 1;

	close(fd);
	free(buf);
	printf("%zu\n", total);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "Usage: %s {splice|enospc-write|enospc-splice} PATH\n",
			argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "splice"))
		return test_splice_and_sendfile(argv[2]);
	if (!strcmp(argv[1], "enospc-write"))
		return test_enospc_write(argv[2]);
	if (!strcmp(argv[1], "enospc-splice"))
		return test_enospc_splice(argv[2]);

	fprintf(stderr, "Unknown mode: %s\n", argv[1]);
	return 2;
}
