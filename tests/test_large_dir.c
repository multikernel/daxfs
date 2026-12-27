// SPDX-License-Identifier: GPL-2.0
/*
 * Check that a file is found behind more than a million deleted ones.
 *
 * Usage: test_large_dir MOUNTPOINT
 *
 * Deleted names stay on the list of their directory, and new ones go to its
 * head, so the first file ends up last.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NAMES	((1 << 20) + 1000)

static void die(const char *what)
{
	perror(what);
	exit(2);
}

int main(int argc, char **argv)
{
	int i, fd, listed = 0, removed;
	struct dirent *de;
	char name[32];
	DIR *dir;

	if (argc != 2) {
		fprintf(stderr, "Usage: %s MOUNTPOINT\n", argv[0]);
		return 2;
	}
	if (chdir(argv[1]) || mkdir("large", 0755) || chdir("large"))
		die(argv[1]);
	fd = open("first", O_CREAT | O_WRONLY, 0644);
	if (fd < 0)
		die("first");
	close(fd);

	/* A link takes less space than a file */
	for (i = 0; i < NAMES; i++) {
		snprintf(name, sizeof(name), "%d", i);
		if (link("first", name) || unlink(name))
			die(name);
	}

	dir = opendir(".");
	if (!dir)
		die("opendir");
	while ((de = readdir(dir)))
		listed += !strcmp(de->d_name, "first");
	closedir(dir);

	removed = !rmdir("../large");
	if (!removed && errno != ENOTEMPTY)
		die("rmdir");

	printf("file listed %d times, directory %s\n", listed,
	       removed ? "removed with the file in it" : "kept");
	return listed != 1 || removed;
}
