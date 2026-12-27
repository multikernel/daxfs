// SPDX-License-Identifier: GPL-2.0
/*
 * Check that a directory scan copes with changes to the directory.
 *
 * Usage: test_readdir DIRECTORY COUNT
 *
 * The directory may already hold any of the files f0 to f<COUNT - 1>, and
 * nothing else. It takes more than one getdents() call to read COUNT files
 * if they do not fit in the 32 KB buffer of readdir().
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	exit(2);
}

static void create(const char *prefix, int i)
{
	char name[32];
	int fd;

	snprintf(name, sizeof(name), "%s%d", prefix, i);
	fd = open(name, O_CREAT | O_WRONLY, 0644);
	if (fd < 0)
		die(name);
	close(fd);
}

/* Returns how many of the files were not listed exactly once */
static int scan_and_create(DIR *dir, int count)
{
	int *seen = calloc(count, sizeof(*seen));
	int i, created = 0, wrong = 0;
	struct dirent *de;

	if (!seen)
		die("calloc");
	while ((de = readdir(dir))) {
		if (sscanf(de->d_name, "f%d", &i) == 1 && i >= 0 && i < count)
			seen[i]++;
		if (created < count)
			create("new", created++);
	}
	for (i = 0; i < count; i++)
		wrong += seen[i] != 1;
	free(seen);
	return wrong;
}

/* Returns how many files are left */
static int scan_and_delete(DIR *dir)
{
	struct dirent *de;
	int left = 0;

	rewinddir(dir);
	while ((de = readdir(dir)))
		if (de->d_name[0] != '.' && unlink(de->d_name))
			die(de->d_name);

	rewinddir(dir);
	while ((de = readdir(dir)))
		left += de->d_name[0] != '.';
	return left;
}

int main(int argc, char **argv)
{
	int i, count, wrong, left;
	DIR *dir;

	if (argc != 3 || (count = atoi(argv[2])) <= 0) {
		fprintf(stderr, "Usage: %s DIRECTORY COUNT\n", argv[0]);
		return 2;
	}
	if (chdir(argv[1]))
		die(argv[1]);
	for (i = 0; i < count; i++)
		create("f", i);
	dir = opendir(".");
	if (!dir)
		die("opendir");

	wrong = scan_and_create(dir, count);
	left = scan_and_delete(dir);
	closedir(dir);

	printf("%d of %d files not listed once, %d left after deleting all\n",
	       wrong, count, left);
	return wrong || left;
}
