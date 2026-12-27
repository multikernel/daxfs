// SPDX-License-Identifier: GPL-2.0
/*
 * Check that rename() over an existing file never leaves its name missing.
 *
 * Mounts the image of a mounted daxfs a second time and looks for the name
 * there while it is replaced over and over. The second mount shares nothing
 * but the image, so it sees what another kernel would find after a crash at
 * that moment.
 *
 * Usage: test_rename MOUNTPOINT (as root, on a writable dma-buf mount)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../include/daxfs_format.h"

/* From linux/mount.h, which clashes with sys/mount.h */
#define CMD_SET_FD		5
#define CMD_CREATE		6
#define MOVE_FROM_EMPTY_PATH	0x4

#define RUN_SECONDS		2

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

static void create(const char *path)
{
	int fd = open(path, O_CREAT | O_WRONLY, 0644);

	if (fd < 0)
		die(path);
	close(fd);
}

/* Inodes are not reclaimed, so take turns with links to the same two files */
static void replace_forever(const char *mnt, char src[2][4096])
{
	char tmp[4096], name[4096];
	int i;

	snprintf(tmp, sizeof(tmp), "%s/ckpt.tmp", mnt);
	snprintf(name, sizeof(name), "%s/ckpt", mnt);
	for (i = 0;; i = !i) {
		if (link(src[i], tmp))
			die("link");
		if (rename(tmp, name))
			die("rename");
	}
}

/* readdir() reads the image each time, a lookup could hit the dcache */
static int name_listed(DIR *dir)
{
	struct dirent *de;
	int found = 0;

	rewinddir(dir);
	while ((de = readdir(dir)))
		found |= !strcmp(de->d_name, "ckpt");
	return found;
}

int main(int argc, char **argv)
{
	char peer[] = "/tmp/daxfs_peer.XXXXXX", name[4096], src[2][4096];
	unsigned long scans = 0, missing = 0;
	time_t end;
	pid_t pid;
	DIR *dir;
	int i, status;

	if (argc != 2) {
		fprintf(stderr, "Usage: %s MOUNTPOINT\n", argv[0]);
		return 2;
	}
	snprintf(name, sizeof(name), "%s/ckpt", argv[1]);
	create(name);
	for (i = 0; i < 2; i++) {
		snprintf(src[i], sizeof(src[i]), "%s/ckpt.src%d", argv[1], i);
		create(src[i]);
	}

	if (!mkdtemp(peer))
		die("mkdtemp");
	mount_again(argv[1], peer);
	dir = opendir(peer);
	if (!dir)
		die(peer);

	pid = fork();
	if (pid < 0)
		die("fork");
	if (!pid)
		replace_forever(argv[1], src);

	for (end = time(NULL) + RUN_SECONDS; time(NULL) <= end; scans++)
		missing += !name_listed(dir);

	/* The writer only ends by itself on an error */
	if (waitpid(pid, &status, WNOHANG))
		missing = scans;
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);

	closedir(dir);
	umount(peer);
	rmdir(peer);
	unlink(name);
	unlink(src[0]);
	unlink(src[1]);
	snprintf(name, sizeof(name), "%s/ckpt.tmp", argv[1]);
	unlink(name);

	printf("name missing in %lu of %lu scans\n", missing, scans);
	return missing || !scans;
}
