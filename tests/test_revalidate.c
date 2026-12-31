// SPDX-License-Identifier: GPL-2.0
/*
 * Check d_revalidate on peer mounts and under concurrent local mutations, and
 * that two mounts racing for a name cannot both get it.
 *
 * Usage:
 *   test_revalidate peer MOUNTPOINT [BASE_FILE]
 *   test_revalidate rename-mount MOUNTPOINT
 *   test_revalidate create-race MOUNTPOINT
 *   test_revalidate sibling-race MOUNTPOINT
 *   test_revalidate exclusive MOUNTPOINT
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../include/daxfs_format.h"

/* From linux/mount.h, which clashes with sys/mount.h */
#define CMD_SET_FD		5
#define CMD_CREATE		6
#define MOVE_FROM_EMPTY_PATH	0x4

#define RENAME_SECONDS		2
#define CREATE_COUNT		2000
#define SIBLING_ITERS		2000
#define SIBLING_CREATE_CAP	1000
#define STAT_WORKERS		2
#define EXCLUSIVE_ROUNDS	400

static char cleanup_mnt[2][4096];
static char cleanup_dir[4096];

static void cleanup_on_exit(void)
{
	int i;

	for (i = 0; i < 2; i++) {
		if (cleanup_mnt[i][0]) {
			umount2(cleanup_mnt[i], MNT_DETACH);
			cleanup_mnt[i][0] = '\0';
		}
	}
	if (cleanup_dir[0]) {
		rmdir(cleanup_dir);
		cleanup_dir[0] = '\0';
	}
}

static void register_cleanup(const char *m0, const char *m1, const char *dir)
{
	static int registered;

	if (!registered) {
		atexit(cleanup_on_exit);
		registered = 1;
	}
	snprintf(cleanup_mnt[0], sizeof(cleanup_mnt[0]), "%s", m0 ? m0 : "");
	snprintf(cleanup_mnt[1], sizeof(cleanup_mnt[1]), "%s", m1 ? m1 : "");
	snprintf(cleanup_dir, sizeof(cleanup_dir), "%s", dir ? dir : "");
}

static void clear_cleanup(void)
{
	cleanup_mnt[0][0] = '\0';
	cleanup_mnt[1][0] = '\0';
	cleanup_dir[0] = '\0';
}

static int wait_workers_ready(unsigned long *counter, unsigned long target,
			      pid_t *pids, int npids)
{
	int i, status;

	while (__atomic_load_n(counter, __ATOMIC_RELAXED) < target) {
		for (i = 0; i < npids; i++) {
			if (waitpid(pids[i], &status, WNOHANG) != 0)
				return -1;
		}
		usleep(100);
	}
	return 0;
}

static void die(const char *what)
{
	perror(what);
	exit(2);
}

static void mount_again(const char *mnt, const char *peer)
{
	int dir, dmabuf, fs, m;

	dir = open(mnt, O_RDONLY | O_DIRECTORY);
	if (dir < 0)
		die(mnt);
	dmabuf = ioctl(dir, DAXFS_IOC_GET_DMABUF);
	if (dmabuf < 0)
		die("DAXFS_IOC_GET_DMABUF");
	fs = syscall(__NR_fsopen, "daxfs", 0);
	if (fs < 0)
		die("fsopen");
	if (syscall(__NR_fsconfig, fs, CMD_SET_FD, "dmabuf", NULL, dmabuf) ||
	    syscall(__NR_fsconfig, fs, CMD_CREATE, NULL, NULL, 0))
		die("fsconfig");
	m = syscall(__NR_fsmount, fs, 0, 0);
	if (m < 0 || syscall(__NR_move_mount, m, "", AT_FDCWD, peer,
			     MOVE_FROM_EMPTY_PATH))
		die("mount");
	close(m);
	close(fs);
	close(dmabuf);
	close(dir);
}

static void write_text(const char *path, const char *text)
{
	size_t len = strlen(text);
	int fd;

	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0)
		die(path);
	if (write(fd, text, len) != (ssize_t)len)
		die(path);
	close(fd);
}

static int expect_enoent(const char *path, const char *what)
{
	struct stat st;

	errno = 0;
	if (stat(path, &st) == 0 || errno != ENOENT) {
		fprintf(stderr, "%s: expected ENOENT for %s, got errno=%d\n",
			what, path, errno);
		return 1;
	}
	return 0;
}

static int expect_file(const char *path, const char *expect, ino_t expect_ino,
		       const char *what)
{
	char buf[256];
	struct stat st;
	ssize_t n;
	int fd;

	if (stat(path, &st) < 0) {
		fprintf(stderr, "%s: stat(%s) failed: %s\n",
			what, path, strerror(errno));
		return 1;
	}
	if (expect_ino && st.st_ino != expect_ino) {
		fprintf(stderr, "%s: %s inode %llu != expected %llu\n",
			what, path, (unsigned long long)st.st_ino,
			(unsigned long long)expect_ino);
		return 1;
	}
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "%s: open(%s) failed: %s\n",
			what, path, strerror(errno));
		return 1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 0) {
		fprintf(stderr, "%s: read(%s) failed: %s\n",
			what, path, strerror(errno));
		return 1;
	}
	buf[n] = '\0';
	if (strcmp(buf, expect) != 0) {
		fprintf(stderr, "%s: %s content '%s' != '%s'\n",
			what, path, buf, expect);
		return 1;
	}
	return 0;
}

static int test_peer(const char *mnt, const char *base_file)
{
	char peer[] = "/tmp/daxfs_reval_peer.XXXXXX";
	char wpath[4096], wtmp[4096], rpath[4096];
	char wdir[4096], rdir[4096];
	struct stat st_w, st_old;
	int ret = 0;

	if (!mkdtemp(peer))
		die("mkdtemp");
	mount_again(mnt, peer);
	register_cleanup(peer, NULL, peer);

	snprintf(wpath, sizeof(wpath), "%s/rv_new", mnt);
	snprintf(wtmp, sizeof(wtmp), "%s/rv_tmp", mnt);
	snprintf(rpath, sizeof(rpath), "%s/rv_new", peer);

	/* 1. Negative dentry -> file created on peer */
	if (expect_enoent(rpath, "prime negative")) {
		ret = 1;
		goto out;
	}
	write_text(wpath, "from-writer-1");
	if (stat(wpath, &st_w) < 0)
		die(wpath);
	if (expect_file(rpath, "from-writer-1", st_w.st_ino, "neg->pos")) {
		ret = 1;
		goto out_unlink;
	}
	st_old = st_w;

	/* 2. Positive dentry -> replaced via rename on peer */
	write_text(wtmp, "replaced-payload");
	if (rename(wtmp, wpath) < 0)
		die("rename");
	if (stat(wpath, &st_w) < 0)
		die(wpath);
	if (st_w.st_ino == st_old.st_ino) {
		fprintf(stderr, "replace: inode did not change\n");
		ret = 1;
		goto out_unlink;
	}
	if (expect_file(rpath, "replaced-payload", st_w.st_ino, "pos->replaced")) {
		ret = 1;
		goto out_unlink;
	}

	/* 3. Positive dentry -> unlinked on peer */
	if (unlink(wpath) < 0)
		die("unlink");
	if (expect_enoent(rpath, "pos->deleted")) {
		ret = 1;
		goto out;
	}

	/* 4. Negative (tombstoned) dentry -> recreated on peer */
	write_text(wpath, "reborn");
	if (stat(wpath, &st_w) < 0)
		die(wpath);
	if (expect_file(rpath, "reborn", st_w.st_ino, "tombstone->reborn")) {
		ret = 1;
		goto out_unlink;
	}
	unlink(wpath);

	/* 5. Base image file -> deleted then recreated on peer */
	if (base_file) {
		snprintf(wpath, sizeof(wpath), "%s/%s", mnt, base_file);
		snprintf(rpath, sizeof(rpath), "%s/%s", peer, base_file);
		if (stat(rpath, &st_old) < 0)
			die(rpath);
		if (unlink(wpath) < 0)
			die("unlink base");
		if (expect_enoent(rpath, "base->deleted")) {
			ret = 1;
			goto out;
		}
		write_text(wpath, "recreated-base");
		if (stat(wpath, &st_w) < 0)
			die(wpath);
		if (expect_file(rpath, "recreated-base", st_w.st_ino,
				"base->recreated")) {
			ret = 1;
			goto out;
		}
	}

	/* 6. Subdirectory + child created then removed on peer */
	snprintf(wdir, sizeof(wdir), "%s/rv_dir", mnt);
	snprintf(rdir, sizeof(rdir), "%s/rv_dir", peer);
	snprintf(wpath, sizeof(wpath), "%s/rv_dir/child", mnt);
	snprintf(rpath, sizeof(rpath), "%s/rv_dir/child", peer);

	if (expect_enoent(rdir, "prime dir negative")) {
		ret = 1;
		goto out;
	}
	if (mkdir(wdir, 0755) < 0)
		die("mkdir");
	if (expect_enoent(rpath, "prime child negative")) {
		ret = 1;
		goto out_dir;
	}
	write_text(wpath, "nested");
	if (stat(wpath, &st_w) < 0)
		die(wpath);
	if (expect_file(rpath, "nested", st_w.st_ino, "dir child")) {
		ret = 1;
		goto out_dir;
	}
	if (unlink(wpath) < 0 || rmdir(wdir) < 0)
		die("remove dir");
	if (expect_enoent(rdir, "dir->deleted")) {
		ret = 1;
		goto out;
	}

	goto out;

out_dir:
	unlink(wpath);
	rmdir(wdir);
	goto out;
out_unlink:
	unlink(wtmp);
	unlink(wpath);
out:
	umount(peer);
	rmdir(peer);
	clear_cleanup();
	return ret;
}

struct rename_shared {
	int stop;
	unsigned long stats;
};

static int test_rename_mount(const char *mnt)
{
	char dir_a[4096], dir_b[4096], mp_a[4096], mp_b[4096], sent[4096];
	unsigned long renames = 0, stats;
	struct rename_shared *sh;
	struct stat st_dir, st_mp;
	pid_t pids[STAT_WORKERS], ppid = getpid();
	dev_t parent_dev, mp_dev;
	int i, status, detached = 0, worker_err = 0;
	time_t end;

	snprintf(dir_a, sizeof(dir_a), "%s/rv_ren_a", mnt);
	snprintf(dir_b, sizeof(dir_b), "%s/rv_ren_b", mnt);
	snprintf(mp_a, sizeof(mp_a), "%s/rv_ren_a/mp", mnt);
	snprintf(mp_b, sizeof(mp_b), "%s/rv_ren_b/mp", mnt);
	snprintf(sent, sizeof(sent), "%s/rv_ren_a/mp/sentinel", mnt);

	if (mkdir(dir_a, 0755) < 0 || mkdir(mp_a, 0755) < 0)
		die("mkdir");
	if (mount("tmpfs", mp_a, "tmpfs", 0, "size=1M") < 0)
		die("mount tmpfs");
	register_cleanup(mp_a, mp_b, NULL);
	write_text(sent, "mounted");

	if (stat(dir_a, &st_dir) < 0 || stat(mp_a, &st_mp) < 0)
		die("stat");
	parent_dev = st_dir.st_dev;
	mp_dev = st_mp.st_dev;
	if (mp_dev == parent_dev) {
		fprintf(stderr, "tmpfs did not mount onto %s\n", mp_a);
		umount(mp_a);
		clear_cleanup();
		rmdir(mp_a);
		rmdir(dir_a);
		return 2;
	}

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED)
		die("mmap");

	for (i = 0; i < STAT_WORKERS; i++) {
		pids[i] = fork();
		if (pids[i] < 0)
			die("fork");
		if (pids[i] == 0) {
			unsigned long local = 0;
			struct stat st;

			if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 ||
			    getppid() != ppid)
				_exit(1);
			while (!__atomic_load_n(&sh->stop, __ATOMIC_RELAXED)) {
				stat(mp_a, &st);
				stat(mp_b, &st);
				local += 2;
				if ((local & 255) == 0) {
					__atomic_fetch_add(&sh->stats, 256,
							   __ATOMIC_RELAXED);
					local = 0;
				}
			}
			__atomic_fetch_add(&sh->stats, local, __ATOMIC_RELAXED);
			_exit(0);
		}
	}

	/* Ensure stat workers are actively running before renaming */
	if (wait_workers_ready(&sh->stats, 256, pids, STAT_WORKERS) < 0) {
		worker_err = 1;
	} else {
		for (end = time(NULL) + RENAME_SECONDS; time(NULL) < end; ) {
			if (rename(dir_a, dir_b) < 0)
				die("rename a->b");
			if (rename(dir_b, dir_a) < 0)
				die("rename b->a");
			renames += 2;
			if ((renames & 255) == 0) {
				if (stat(sent, &st_mp) < 0 ||
				    st_mp.st_dev != mp_dev) {
					detached = 1;
					break;
				}
			}
		}
	}

	__atomic_store_n(&sh->stop, 1, __ATOMIC_RELAXED);
	for (i = 0; i < STAT_WORKERS; i++) {
		if (waitpid(pids[i], &status, 0) < 0 ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			worker_err = 1;
	}

	stats = __atomic_load_n(&sh->stats, __ATOMIC_RELAXED);
	munmap(sh, sizeof(*sh));

	if (stat(sent, &st_mp) < 0 || st_mp.st_dev != mp_dev)
		detached = 1;

	umount(mp_a);
	umount(mp_b);
	clear_cleanup();
	rmdir(mp_a);
	rmdir(mp_b);
	rmdir(dir_a);
	rmdir(dir_b);

	printf("renames=%lu stats=%lu detached=%d\n", renames, stats, detached);
	return detached || worker_err || !renames || !stats;
}

struct create_shared {
	int idx;
	int stop;
	unsigned long stats;
};

static int ends_with(const char *s, const char *suffix)
{
	size_t slen = strlen(s), suflen = strlen(suffix);

	return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

static int test_create_race(const char *mnt)
{
	char dir[4096], name[64], fdpath[64], linkbuf[4096];
	unsigned long deleted = 0, stats;
	struct create_shared *sh;
	pid_t pids[STAT_WORKERS], ppid = getpid();
	int i, status, worker_err = 0;

	snprintf(dir, sizeof(dir), "%s/rv_cr", mnt);
	if (mkdir(dir, 0755) < 0)
		die("mkdir");
	if (chdir(dir) < 0)
		die(dir);

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED)
		die("mmap");

	for (i = 0; i < STAT_WORKERS; i++) {
		pids[i] = fork();
		if (pids[i] < 0)
			die("fork");
		if (pids[i] == 0) {
			unsigned long local = 0;
			char p0[64], p1[64];
			struct stat st;

			if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 ||
			    getppid() != ppid)
				_exit(1);
			while (!__atomic_load_n(&sh->stop, __ATOMIC_RELAXED)) {
				int idx = __atomic_load_n(&sh->idx,
							  __ATOMIC_ACQUIRE);

				snprintf(p0, sizeof(p0), "f%d", idx);
				snprintf(p1, sizeof(p1), "f%d", idx + 1);
				stat(p0, &st);
				stat(p1, &st);
				local += 2;
				if ((local & 255) == 0) {
					__atomic_fetch_add(&sh->stats, 256,
							   __ATOMIC_RELAXED);
					local = 0;
				}
			}
			__atomic_fetch_add(&sh->stats, local, __ATOMIC_RELAXED);
			_exit(0);
		}
	}

	/* Ensure stat workers are actively hammering f0/f1 before creating */
	if (wait_workers_ready(&sh->stats, 256, pids, STAT_WORKERS) < 0) {
		worker_err = 1;
	} else {
		for (i = 0; i < CREATE_COUNT; i++) {
			ssize_t n;
			int fd;

			__atomic_store_n(&sh->idx, i, __ATOMIC_RELEASE);
			snprintf(name, sizeof(name), "f%d", i);
			fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0644);
			if (fd < 0)
				die(name);

			snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
			n = readlink(fdpath, linkbuf, sizeof(linkbuf) - 1);
			if (n < 0)
				die("readlink");
			linkbuf[n] = '\0';
			if (ends_with(linkbuf, " (deleted)"))
				deleted++;
			close(fd);
		}
	}

	__atomic_store_n(&sh->stop, 1, __ATOMIC_RELAXED);
	for (i = 0; i < STAT_WORKERS; i++) {
		if (waitpid(pids[i], &status, 0) < 0 ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			worker_err = 1;
	}

	stats = __atomic_load_n(&sh->stats, __ATOMIC_RELAXED);
	munmap(sh, sizeof(*sh));

	for (i = 0; i < CREATE_COUNT; i++) {
		snprintf(name, sizeof(name), "f%d", i);
		unlink(name);
	}
	if (chdir("/") < 0)
		die("chdir");
	rmdir(dir);

	printf("deleted=%lu of %d creates (stats=%lu)\n",
	       deleted, CREATE_COUNT, stats);
	return deleted != 0 || worker_err || !stats;
}

struct sibling_shared {
	int stop;
	unsigned long ops;
};

/*
 * Verify local mutations on sibling names in a directory never mask remote
 * creation or removal of another name in the same directory.
 *
 * Mount 1 ("peer") primes a cached negative dentry for rv_sib/done while two
 * local workers hammer creates/links/unlinks/renames on unrelated names in
 * rv_sib. Mount 0 ("mnt") creates and removes rv_sib/done; stat() on mount 1
 * must observe every transition immediately.
 */
static int test_sibling_race(const char *mnt)
{
	char peer[] = "/tmp/daxfs_reval_sib.XXXXXX";
	char wdir[4096], rdir[4096], wdone[4096], rdone[4096];
	char wsrc[2][4096], rsrc[4096], rrena[4096], rrenb[4096];
	char rlnk[4096], rcr[4096];
	unsigned long stale_enoent = 0, stale_exists = 0, ops;
	struct sibling_shared *sh;
	struct stat st_w[2], st_r;
	pid_t pids[2], ppid = getpid();
	int i, status, worker_err = 0;

	if (!mkdtemp(peer))
		die("mkdtemp");
	mount_again(mnt, peer);
	register_cleanup(peer, NULL, peer);

	snprintf(wdir, sizeof(wdir), "%s/rv_sib", mnt);
	snprintf(rdir, sizeof(rdir), "%s/rv_sib", peer);
	snprintf(wdone, sizeof(wdone), "%s/rv_sib/done", mnt);
	snprintf(rdone, sizeof(rdone), "%s/rv_sib/done", peer);
	snprintf(wsrc[0], sizeof(wsrc[0]), "%s/rv_sib/done_src0", mnt);
	snprintf(wsrc[1], sizeof(wsrc[1]), "%s/rv_sib/done_src1", mnt);
	snprintf(rsrc, sizeof(rsrc), "%s/rv_sib/sib_src", peer);
	snprintf(rrena, sizeof(rrena), "%s/rv_sib/sib_ren_a", peer);
	snprintf(rrenb, sizeof(rrenb), "%s/rv_sib/sib_ren_b", peer);
	snprintf(rlnk, sizeof(rlnk), "%s/rv_sib/sib_lnk", peer);
	snprintf(rcr, sizeof(rcr), "%s/rv_sib/sib_cr", peer);

	if (mkdir(wdir, 0755) < 0)
		die("mkdir rv_sib");
	write_text(wsrc[0], "done0");
	write_text(wsrc[1], "done1");
	write_text(rsrc, "sib");
	write_text(rrena, "ren");

	if (stat(wsrc[0], &st_w[0]) < 0 || stat(wsrc[1], &st_w[1]) < 0)
		die("stat done_src");

	/* Prime cached negative dentry for rv_sib/done on peer */
	if (expect_enoent(rdone, "prime sibling negative")) {
		unlink(rrena);
		unlink(rsrc);
		unlink(wsrc[0]);
		unlink(wsrc[1]);
		rmdir(wdir);
		umount(peer);
		rmdir(peer);
		clear_cleanup();
		return 1;
	}

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED)
		die("mmap");

	/* Worker 0: create/unlink (bounded inodes) + link/unlink churn */
	pids[0] = fork();
	if (pids[0] < 0)
		die("fork");
	if (pids[0] == 0) {
		unsigned long local = 0, creates = 0;

		if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != ppid)
			_exit(1);
		while (!__atomic_load_n(&sh->stop, __ATOMIC_RELAXED)) {
			if (creates < SIBLING_CREATE_CAP) {
				int fd = open(rcr,
					      O_CREAT | O_EXCL | O_WRONLY,
					      0644);
				if (fd < 0)
					_exit(2);
				close(fd);
				if (unlink(rcr) < 0)
					_exit(3);
				creates++;
			} else {
				if (link(rsrc, rlnk) < 0)
					_exit(4);
				if (unlink(rlnk) < 0)
					_exit(5);
			}
			local++;
			if ((local & 63) == 0) {
				__atomic_fetch_add(&sh->ops, 64,
						   __ATOMIC_RELAXED);
				local = 0;
			}
		}
		__atomic_fetch_add(&sh->ops, local, __ATOMIC_RELAXED);
		_exit(0);
	}

	/* Worker 1: continuous sibling rename churn (zero new inodes) */
	pids[1] = fork();
	if (pids[1] < 0)
		die("fork");
	if (pids[1] == 0) {
		unsigned long local = 0;

		if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != ppid)
			_exit(1);
		while (!__atomic_load_n(&sh->stop, __ATOMIC_RELAXED)) {
			if (rename(rrena, rrenb) < 0)
				_exit(6);
			if (rename(rrenb, rrena) < 0)
				_exit(7);
			local += 2;
			if ((local & 63) == 0) {
				__atomic_fetch_add(&sh->ops, 64,
						   __ATOMIC_RELAXED);
				local = 0;
			}
		}
		__atomic_fetch_add(&sh->ops, local, __ATOMIC_RELAXED);
		_exit(0);
	}

	/* Wait until sibling mutations are actively running in rv_sib */
	if (wait_workers_ready(&sh->ops, 128, pids, 2) < 0) {
		worker_err = 1;
	} else {
		for (i = 0; i < SIBLING_ITERS; i++) {
			int idx = i & 1;

			/* Remote mount creates rv_sib/done */
			if (link(wsrc[idx], wdone) < 0)
				die("link done");

			/* Local stat on peer must see it despite sibling churn */
			if (stat(rdone, &st_r) < 0 ||
			    st_r.st_ino != st_w[idx].st_ino)
				stale_enoent++;

			/* Remote mount removes rv_sib/done */
			if (unlink(wdone) < 0)
				die("unlink done");

			/* Local stat on peer must see ENOENT (also primes negative) */
			if (stat(rdone, &st_r) == 0 || errno != ENOENT)
				stale_exists++;
		}
	}

	__atomic_store_n(&sh->stop, 1, __ATOMIC_RELAXED);
	for (i = 0; i < 2; i++) {
		if (waitpid(pids[i], &status, 0) < 0 ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			worker_err = 1;
	}

	ops = __atomic_load_n(&sh->ops, __ATOMIC_RELAXED);
	munmap(sh, sizeof(*sh));

	unlink(rdone);
	unlink(rcr);
	unlink(rlnk);
	unlink(rrena);
	unlink(rrenb);
	unlink(rsrc);
	unlink(wsrc[0]);
	unlink(wsrc[1]);
	rmdir(wdir);
	umount(peer);
	rmdir(peer);
	clear_cleanup();

	printf("iters=%d sibling_ops=%lu stale_enoent=%lu stale_exists=%lu worker_err=%d\n",
	       SIBLING_ITERS, ops, stale_enoent, stale_exists, worker_err);
	return stale_enoent != 0 || stale_exists != 0 || worker_err || !ops;
}

static int try_create(const char *name, const char *own)
{
	int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0644);

	(void)own;
	return fd < 0 ? -1 : close(fd);
}

static ino_t opened_ino;

static int try_open(const char *name, const char *own)
{
	int fd = open(name, O_CREAT | O_WRONLY, 0644);
	struct stat st;

	(void)own;
	if (fd < 0 || fstat(fd, &st))
		return -1;
	opened_ino = st.st_ino;
	return close(fd);
}

static int try_mkdir(const char *name, const char *own)
{
	(void)own;
	return mkdir(name, 0755);
}

static int try_symlink(const char *name, const char *own)
{
	return symlink(own, name);
}

static int try_link(const char *name, const char *own)
{
	return link(own, name);
}

static int try_rename_to(const char *name, const char *own)
{
	return renameat2(AT_FDCWD, own, AT_FDCWD, name, RENAME_NOREPLACE);
}

static int try_rename_from(const char *name, const char *own)
{
	return rename(name, own);
}

static int try_unlink(const char *name, const char *own)
{
	(void)own;
	return unlink(name);
}

static const struct contest {
	const char *what;
	int (*try)(const char *name, const char *own);
	int loser_err;		/* 0 if both sides should succeed */
	int has_own;		/* Each side starts with a file of its own */
	int has_name;		/* The contested name starts out existing */
} contests[] = {
	{ "create",	 try_create,	  EEXIST, 0, 0 },
	{ "open",	 try_open,	  0,	  0, 0 },
	{ "mkdir",	 try_mkdir,	  EEXIST, 0, 0 },
	{ "symlink",	 try_symlink,	  EEXIST, 0, 0 },
	{ "link",	 try_link,	  EEXIST, 1, 0 },
	{ "rename-to",	 try_rename_to,	  EEXIST, 1, 0 },
	{ "rename-from", try_rename_from, ENOENT, 0, 1 },
	{ "unlink",	 try_unlink,	  ENOENT, 0, 1 },
};

struct exclusive_shared {
	int arrived;
	int err[2];
	ino_t ino[2];
};

static void line_up(struct exclusive_shared *sh, int target)
{
	__atomic_add_fetch(&sh->arrived, 1, __ATOMIC_ACQ_REL);
	while (__atomic_load_n(&sh->arrived, __ATOMIC_ACQUIRE) < target)
		;
}

static void contend(const struct contest *t, const char *mnt, int side,
		    int round, struct exclusive_shared *sh)
{
	char name[4096], own[4096];
	struct stat st;

	snprintf(name, sizeof(name), "%s/rv_ex/%s%d", mnt, t->what, round / 2);
	snprintf(own, sizeof(own), "%s/rv_ex/own%d", mnt, side);

	/* Look the names up early, so that both sides race in the overlay */
	lstat(name, &st);
	lstat(own, &st);

	opened_ino = 0;
	line_up(sh, 2);
	sh->err[side] = t->try(name, own) ? errno : 0;
	line_up(sh, 4);
	if (opened_ino)
		sh->ino[side] = opened_ino;
	else
		sh->ino[side] = lstat(name, &st) ? 0 : st.st_ino;
}

static int run_contest(const struct contest *t, const char *mnt,
		       const char *peer, struct exclusive_shared *sh)
{
	int round, side, status, both = 0, other = 0, differ = 0;
	char name[4096], own[2][4096], path[4096];
	const char *winner;

	for (side = 0; side < 2; side++)
		snprintf(own[side], sizeof(own[side]), "%s/rv_ex/own%d", mnt,
			 side);

	for (round = 0; round < EXCLUSIVE_ROUNDS; round++) {
		pid_t pid;

		/* Every other round contends for a name deleted before */
		snprintf(name, sizeof(name), "%s/rv_ex/%s%d", mnt, t->what,
			 round / 2);
		if (t->has_name)
			write_text(name, "");
		for (side = 0; side < 2 && t->has_own; side++)
			write_text(own[side], "");

		sh->arrived = 0;
		pid = fork();
		if (pid < 0)
			die("fork");
		if (!pid) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			contend(t, peer, 1, round, sh);
			_exit(0);
		}
		contend(t, mnt, 0, round, sh);
		if (waitpid(pid, &status, 0) < 0 || status)
			die("contender");

		if (t->loser_err && !sh->err[0] && !sh->err[1])
			both++;
		else if (sh->err[0] + sh->err[1] != t->loser_err)
			other++;
		if (sh->ino[0] != sh->ino[1])
			differ++;

		/* Only the winner's mount knows the link count of its file */
		winner = sh->err[0] ? peer : mnt;
		snprintf(path, sizeof(path), "%s/rv_ex/%s%d", winner, t->what,
			 round / 2);
		if (remove(path) && errno != ENOENT)
			die(path);
		for (side = 0; side < 2; side++) {
			snprintf(path, sizeof(path), "%s/rv_ex/own%d", winner,
				 side);
			if (remove(path) && errno != ENOENT)
				die(path);
		}
	}

	printf("%s: both_won=%d other_errors=%d differ=%d\n", t->what, both,
	       other, differ);
	return both || other || differ;
}

static int test_exclusive(const char *mnt)
{
	char peer[] = "/tmp/daxfs_reval_peer.XXXXXX";
	struct exclusive_shared *sh;
	char dir[4096];
	unsigned int i;
	int ret = 0;

	if (!mkdtemp(peer))
		die("mkdtemp");
	mount_again(mnt, peer);
	register_cleanup(peer, NULL, peer);

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED)
		die("mmap");
	snprintf(dir, sizeof(dir), "%s/rv_ex", mnt);
	if (mkdir(dir, 0755) < 0)
		die("mkdir");

	/* fork() must not copy unwritten output */
	setvbuf(stdout, NULL, _IONBF, 0);
	for (i = 0; i < sizeof(contests) / sizeof(contests[0]); i++)
		ret |= run_contest(&contests[i], mnt, peer, sh);

	rmdir(dir);
	munmap(sh, sizeof(*sh));
	umount(peer);
	rmdir(peer);
	clear_cleanup();
	return ret;
}

int main(int argc, char **argv)
{
	if (argc < 3 || argc > 4) {
		fprintf(stderr,
			"Usage: %s {peer|rename-mount|create-race|sibling-race|exclusive} MOUNTPOINT [BASE_FILE]\n",
			argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "peer"))
		return test_peer(argv[2], argc == 4 ? argv[3] : NULL);
	if (!strcmp(argv[1], "rename-mount"))
		return test_rename_mount(argv[2]);
	if (!strcmp(argv[1], "create-race"))
		return test_create_race(argv[2]);
	if (!strcmp(argv[1], "sibling-race"))
		return test_sibling_race(argv[2]);
	if (!strcmp(argv[1], "exclusive"))
		return test_exclusive(argv[2]);

	fprintf(stderr, "Unknown mode: %s\n", argv[1]);
	return 2;
}
