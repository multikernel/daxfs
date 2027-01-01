// SPDX-License-Identifier: GPL-2.0
/*
 * Check that rename() over an existing file never leaves its name missing.
 *
 * Mounts the region of a mounted daxfs a second time and looks for the name
 * there while it is replaced over and over. The second mount shares nothing
 * but the region, so it sees what another kernel would find after a crash at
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

#include "peer.h"

#define RUN_SECONDS		2

static void create(const char *path)
{
	int fd = open(path, O_CREAT | O_WRONLY, 0644);

	if (fd < 0)
		die(path);
	close(fd);
}

static void replace_forever(const char *mnt)
{
	char tmp[4096], name[4096];

	snprintf(tmp, sizeof(tmp), "%s/ckpt.tmp", mnt);
	snprintf(name, sizeof(name), "%s/ckpt", mnt);
	for (;;) {
		create(tmp);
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
	char peer[] = "/tmp/daxfs_peer.XXXXXX", name[4096];
	unsigned long scans = 0, missing = 0;
	time_t end;
	pid_t pid;
	DIR *dir;
	int status;

	if (argc != 2) {
		fprintf(stderr, "Usage: %s MOUNTPOINT\n", argv[0]);
		return 2;
	}
	snprintf(name, sizeof(name), "%s/ckpt", argv[1]);
	create(name);

	if (!mkdtemp(peer))
		die("mkdtemp");
	mount_peer(argv[1], peer, NULL, 0);
	dir = opendir(peer);
	if (!dir)
		die(peer);

	pid = fork();
	if (pid < 0)
		die("fork");
	if (!pid)
		replace_forever(argv[1]);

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
	snprintf(name, sizeof(name), "%s/ckpt.tmp", argv[1]);
	unlink(name);

	printf("name missing in %lu of %lu scans\n", missing, scans);
	return missing || !scans;
}
