// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs storage: taking over from a kernel that died
 *
 * What the region says about the host directory can be wrong then. The kernel
 * may have died before it could record a change. It also took with it what its
 * filesystem had not yet sent to the disk, so changes that were recorded can be
 * undone: files are back at an old path or not deleted, and new ones are gone.
 *
 * So look at every path that a file can be at. All of them are still known, as
 * names and inodes are only used again once the host directories are synced.
 * The next flush does the rest.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/bsearch.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include "host.h"

struct host_file {
	u64 ino;		/* On the host */
	bool dir;
	bool checked;
	struct daxfs_inode_entry *entry;
	u64 found;		/* Where it is, see DAXFS_HOST_* */
};

struct host_files {
	struct host_file *files;
	size_t count;
};

static int cmp_files(const void *a, const void *b)
{
	const struct host_file *x = a, *y = b;

	if (x->ino != y->ino)
		return x->ino < y->ino ? -1 : 1;
	return x->dir - y->dir;
}

static struct host_file *find_file(struct host_files *all, u64 ino, bool dir)
{
	struct host_file key = { .ino = ino, .dir = dir };

	return bsearch(&key, all->files, all->count, sizeof(key), cmp_files);
}

static bool on_host(struct daxfs_inode_entry *entry)
{
	return entry->host_ino && le64_to_cpu(entry->ino) != DAXFS_ROOT_INO;
}

/* Is the host file of @entry at @where? */
static bool host_file_at(struct daxfs_info *info,
			 struct daxfs_inode_entry *entry, u64 where, char *buf)
{
	char *path = host_path(info, entry, where, buf);
	bool dir;

	return !IS_ERR(path) && entry->host_ino &&
	       host_ino_at(info->host, path, &dir) ==
			le64_to_cpu(entry->host_ino) &&
	       dir == S_ISDIR(daxfs_load32(&entry->mode));
}

static int collect_files(struct daxfs_info *info, struct host_files *all)
{
	u64 ino = 0;
	struct daxfs_inode_entry *entry;
	size_t count = 0;

	while ((entry = daxfs_tree_next_inode(info, &ino)))
		count += on_host(entry);
	all->files = kvcalloc(count + 1, sizeof(*all->files), GFP_KERNEL);
	if (!all->files)
		return -ENOMEM;

	ino = 0;
	while (all->count < count &&
	       (entry = daxfs_tree_next_inode(info, &ino)))
		if (on_host(entry))
			all->files[all->count++] = (struct host_file) {
				.ino = le64_to_cpu(entry->host_ino),
				.dir = S_ISDIR(daxfs_load32(&entry->mode)),
				.entry = entry };
	sort(all->files, all->count, sizeof(*all->files), cmp_files, NULL);
	return 0;
}

/* @entry is not on the host. Have the next flush create it if it has a name. */
static int not_found(struct daxfs_info *info, struct daxfs_inode_entry *entry)
{
	bool is_new = daxfs_entry_has_flag(entry, DAXFS_INODE_NEW);
	int ret;

	if (S_ISREG(daxfs_load32(&entry->mode)) && is_new) {
		/* All of its data is still in the cache */
		ret = daxfs_lock(info, &entry->lock);
		if (ret)
			return ret;
		daxfs_store64(&entry->host_valid, 0);
		daxfs_unlock(info, &entry->lock);
	} else if (S_ISREG(daxfs_load32(&entry->mode)) &&
		   daxfs_load32(&entry->nlink)) {
		pr_err("daxfs: the host file of inode %llu is gone\n",
		       le64_to_cpu(entry->ino));
		return 0;
	}
	daxfs_publish64(&entry->host_name, DAXFS_HOST_NONE);
	entry->host_ino = 0;
	daxfs_entry_changed(entry);
	return 0;
}

static struct host_file *parent_dir(struct daxfs_info *info,
				    struct host_files *all,
				    struct host_file *dir)
{
	struct daxfs_inode_entry *parent;
	struct daxfs_dirent_entry *de;

	de = daxfs_tree_name(info, daxfs_load64(&dir->entry->name));
	parent = de ? daxfs_tree_inode(info, le64_to_cpu(de->parent_ino)) :
		      NULL;
	return parent ? find_file(all, le64_to_cpu(parent->host_ino), true) :
			NULL;
}

/* Directories are not renamed, but a deleted one goes to the stage directory */
static int check_dir(struct daxfs_info *info, struct host_file *dir)
{
	struct daxfs_inode_entry *entry = dir->entry;
	u64 places[] = { daxfs_load64(&entry->name), DAXFS_HOST_STAGED };
	int i;

	dir->checked = true;
	for (i = 0; i < ARRAY_SIZE(places); i++) {
		if (!host_file_at(info, entry, places[i], info->host->path))
			continue;
		dir->found = places[i];
		daxfs_publish64(&entry->host_name, places[i]);
		return 0;
	}
	return not_found(info, entry);
}

/* The paths of everything else depend on these, so the parents go first */
static int check_dirs(struct daxfs_info *info, struct host_files *all)
{
	size_t i;
	int ret;

	for (i = 0; i < all->count; i++) {
		while (all->files[i].dir && !all->files[i].checked) {
			struct host_file *dir = &all->files[i], *parent;
			int depth;

			for (depth = 0; depth < PATH_MAX; depth++) {
				parent = parent_dir(info, all, dir);
				if (!parent || parent->checked)
					break;
				dir = parent;
			}
			ret = check_dir(info, dir);
			if (ret)
				return ret;
			cond_resched();
		}
	}
	return 0;
}

/* See what is at the path of each name in the tree, deleted or not */
static void check_names(struct daxfs_info *info, struct host_files *all)
{
	u64 nr = 0;
	struct daxfs_inode_entry *parent;
	struct daxfs_dirent_entry *de;
	char name[DAXFS_NAME_MAX];

	while ((de = daxfs_tree_next_name(info, &nr))) {
		u32 len = daxfs_tree_copy_name(de, name);
		u64 ino = 0, child;
		struct host_file *file;
		char *path;
		bool dir;

		/* One that is not may have the path of another that is */
		if (!len ||
		    daxfs_tree_lookup(info, le64_to_cpu(de->parent_ino),
				      name, len, &child) != de)
			continue;
		parent = daxfs_tree_inode(info, le64_to_cpu(de->parent_ino));
		path = parent ? host_path(info, parent, nr, info->host->path) :
				ERR_PTR(-EIO);
		if (!IS_ERR(path))
			ino = host_ino_at(info->host, path, &dir);
		file = ino ? find_file(all, ino, dir) : NULL;
		daxfs_publish64(&de->host,
				file ? le64_to_cpu(file->entry->ino) : 0);
		if (file && (!file->found ||
			     daxfs_load64(&file->entry->name) == nr))
			file->found = nr;
		cond_resched();
	}
}

static int check_file(struct daxfs_info *info, struct host_file *file)
{
	struct daxfs_inode_entry *entry = file->entry;
	struct daxfs_host *host = info->host;
	bool live = daxfs_load32(&entry->nlink);
	int ret;

	if (host_file_at(info, entry, DAXFS_HOST_STAGED, host->path)) {
		if (live && file->found) {
			/* It was about to be replaced at the other path */
			ret = host_remove(host,
					  host_path(info, entry,
						    DAXFS_HOST_STAGED,
						    host->path));
			if (ret)
				return ret;
		} else {
			file->found = DAXFS_HOST_STAGED;
		}
	}
	if (!file->found)
		return not_found(info, entry);

	daxfs_publish64(&entry->host_name, file->found);
	if (live && file->found != daxfs_load64(&entry->name) &&
	    !daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK))
		daxfs_entry_changed(entry);
	return 0;
}

/* Call this before the threads start, as they rely on it */
int daxfs_take_over(struct daxfs_info *info)
{
	struct host_files all = {};
	size_t i;
	int ret;

	pr_info("daxfs: the last disk I/O did not end cleanly, checking the host directory\n");
	ret = collect_files(info, &all);
	if (!ret)
		ret = check_dirs(info, &all);
	if (!ret)
		check_names(info, &all);
	for (i = 0; !ret && i < all.count; i++) {
		if (!all.files[i].dir)
			ret = check_file(info, &all.files[i]);
		cond_resched();
	}
	kvfree(all.files);
	return ret;
}
