// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs storage: reads files from the host directory, and writes changes back
 * to the same paths
 *
 * One participant holds the storage lease and runs two threads. The fill
 * thread reads the pages that are asked for. The flush thread brings the
 * directory up to date. It only ever gives a name to a file whose data is on
 * disk, so the directory is usable after a crash at any point.
 *
 * Every change to the host is recorded in the region after it was made. If
 * this kernel dies in between, the next one to hold the lease finds the file
 * by its inode number.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/bsearch.h>
#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/statfs.h>
#include "host.h"

#define FLUSH_INTERVAL		(5 * HZ)

/*
 * ============================================================================
 * Paths
 * ============================================================================
 */

/*
 * Write the path below the export directory of an inode that is at @where, see
 * DAXFS_HOST_*. Returns a pointer into @buf, which has PATH_MAX bytes, or
 * -ENOENT if a parent is not on the host yet.
 */
static char *host_path(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		       u64 where, char *buf)
{
	char *pos = buf + PATH_MAX - 1;

	*pos = '\0';
	while (le64_to_cpu(entry->ino) != DAXFS_ROOT_INO) {
		struct daxfs_dirent_entry *de;
		char staged[64];
		const char *name;
		u32 len;

		if (where == DAXFS_HOST_NONE)
			return ERR_PTR(-ENOENT);
		if (where == DAXFS_HOST_STAGED) {
			de = NULL;
			name = staged;
			len = scnprintf(staged, sizeof(staged),
					DAXFS_STAGE_DIR "/%llx-%llu.%u",
					le64_to_cpu(info->super->fsid),
					le64_to_cpu(entry->ino),
					le32_to_cpu(entry->gen));
		} else {
			de = daxfs_tree_dirent_ref(info, where);
			if (!de)
				return ERR_PTR(-EIO);
			name = de->name;
			len = le32_to_cpu(de->name_len);
		}

		if (pos - buf < len + 1)
			return ERR_PTR(-ENAMETOOLONG);
		if (*pos)
			*--pos = '/';
		pos -= len;
		memcpy(pos, name, len);

		if (!de)
			break;
		entry = daxfs_tree_inode(info, le64_to_cpu(de->parent_ino));
		if (!entry)
			return ERR_PTR(-EIO);
		where = daxfs_load64(&entry->host_name);
	}

	if (!*pos)
		*--pos = '.';
	return pos;
}

/* Is the host file of @entry at @where? */
static bool host_file_at(struct daxfs_info *info,
			 struct daxfs_inode_entry *entry, u64 where, char *buf)
{
	char *path = host_path(info, entry, where, buf);

	return !IS_ERR(path) && entry->host_ino &&
	       host_ino_at(info->host, path) == le64_to_cpu(entry->host_ino);
}

/*
 * Find the host file of @entry. It may have moved without host_name saying
 * so, if the kernel that did it died, or while the fill thread looks for it.
 */
static u64 find_host_file(struct daxfs_info *info,
			  struct daxfs_inode_entry *entry, char *buf)
{
	u64 places[] = {
		daxfs_load64(&entry->host_name),
		daxfs_load64(&entry->name),
		DAXFS_HOST_STAGED,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(places); i++)
		if (places[i] && host_file_at(info, entry, places[i], buf))
			return places[i];
	return DAXFS_HOST_NONE;
}

struct file *open_host_file(struct daxfs_info *info,
			    struct daxfs_inode_entry *entry, int flags,
			    char *buf)
{
	struct file *file;
	char *path;
	u64 where;
	int tries;

	for (tries = 0; tries < 3; tries++) {
		path = host_path(info, entry, daxfs_load64(&entry->host_name),
				 buf);
		file = IS_ERR(path) ? ERR_CAST(path) :
				      host_open(info->host, path, flags, 0);
		if (!IS_ERR(file)) {
			if (host_ino(&file->f_path) ==
			    daxfs_load64(&entry->host_ino))
				return file;
			fput(file);
		}

		where = find_host_file(info, entry, buf);
		path = where ? host_path(info, entry, where, buf) :
			       ERR_PTR(-ENOENT);
		file = IS_ERR(path) ? ERR_CAST(path) :
				      host_open(info->host, path, flags, 0);
		if (!IS_ERR(file)) {
			if (host_ino(&file->f_path) ==
			    daxfs_load64(&entry->host_ino))
				return file;
			fput(file);
		}
		msleep(1);
	}
	return IS_ERR(file) ? file : ERR_PTR(-ESTALE);
}

/*
 * ============================================================================
 * Changes to the host, by the flush thread
 * ============================================================================
 */

/* Have the directory that a path through @where is in synced at the end */
static void note_dir(struct daxfs_info *info, u64 where)
{
	struct daxfs_dirent_entry *de = NULL;
	unsigned long ino = 0;		/* The stage directory */

	if (where & 1)
		de = daxfs_tree_dirent_ref(info, where);
	if (de)
		ino = le64_to_cpu(de->parent_ino);
	xa_store(&info->host->dirs, ino, xa_mk_value(1), GFP_KERNEL);
}

static int apply_attrs(struct daxfs_inode_entry *entry, const struct path *path)
{
	struct iattr attr = {
		.ia_valid = ATTR_UID | ATTR_GID | ATTR_MTIME | ATTR_MTIME_SET |
			    ATTR_CTIME,
		.ia_uid = make_kuid(&init_user_ns, daxfs_load32(&entry->uid)),
		.ia_gid = make_kgid(&init_user_ns, daxfs_load32(&entry->gid)),
		.ia_mtime = daxfs_decode_time(READ_ONCE(entry->mtime)),
	};
	umode_t mode = daxfs_load32(&entry->mode);
	int ret;

	ktime_get_coarse_real_ts64(&attr.ia_ctime);
	if (S_ISLNK(mode))
		return host_setattr(path, &attr);

	/* A change of owner can clear the setuid bit, so the mode goes last */
	ret = host_setattr(path, &attr);
	if (ret)
		return ret;
	attr.ia_valid = ATTR_MODE | ATTR_CTIME;
	attr.ia_mode = mode;
	return host_setattr(path, &attr);
}

/* Find another name on the host for an inode that came with several */
static u64 other_host_name(struct daxfs_info *info,
			   struct daxfs_inode_entry *entry,
			   struct daxfs_dirent_entry *not)
{
	struct daxfs_tree_iter iter = {};
	struct daxfs_dirent_entry *de;

	while ((de = daxfs_tree_next_dirent(info, &iter)))
		if (de != not && de->host == entry->ino)
			return daxfs_pool_ref(info, de);
	return DAXFS_HOST_NONE;
}

/* Have a file in the stage directory as well as where it is */
static int stage_link(struct daxfs_info *info, struct daxfs_inode_entry *entry)
{
	struct daxfs_host *host = info->host;
	struct file *file;
	char *staged;
	int ret;

	file = open_host_file(info, entry, O_PATH, host->path);
	if (IS_ERR(file))
		return PTR_ERR(file);
	staged = host_path(info, entry, DAXFS_HOST_STAGED, host->path);
	ret = IS_ERR(staged) ? PTR_ERR(staged) : host_link(host, file, staged);
	fput(file);
	return ret;
}

/* Move what is at the host path @here to the stage directory */
static int stage_move(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      u64 here)
{
	struct daxfs_host *host = info->host;
	char *path = host_path(info, entry, here, host->path);
	char *staged = host_path(info, entry, DAXFS_HOST_STAGED, host->path2);
	int ret;

	if (IS_ERR(path) || IS_ERR(staged))
		return IS_ERR(path) ? PTR_ERR(path) : PTR_ERR(staged);
	ret = host_rename(host, path, staged);
	/* Done by a kernel that died before it could record it */
	return ret == -ENOENT ? 0 : ret;
}

/*
 * @entry is about to lose its host path @here. If it is still needed, have it
 * somewhere else as well: under another name that it came with, or in the stage
 * directory. A deleted directory goes there too, and its content is deleted
 * from there.
 */
static int keep_elsewhere(struct daxfs_info *info,
			  struct daxfs_inode_entry *entry,
			  struct daxfs_dirent_entry *here)
{
	u64 ref = daxfs_pool_ref(info, here), other;
	bool dir = S_ISDIR(le32_to_cpu(entry->mode));
	int ret;

	if (daxfs_load64(&entry->host_name) != ref)
		return 0;
	if (daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK)) {
		other = other_host_name(info, entry, here);
		if (other) {
			daxfs_publish64(&entry->host_name, other);
			return 0;
		}
	}
	if (!dir && !daxfs_load32(&entry->nlink) &&
	    !daxfs_load64(&entry->users))
		return 0;

	ret = dir ? -EPERM : stage_link(info, entry);
	/* Not every filesystem has hard links, and their number is limited */
	if (ret == -EPERM || ret == -EOPNOTSUPP || ret == -EMLINK ||
	    ret == -ENOENT)
		ret = stage_move(info, entry, ref);
	if (ret)
		return ret;
	note_dir(info, DAXFS_HOST_STAGED);
	daxfs_publish64(&entry->host_name, DAXFS_HOST_STAGED);
	return 0;
}

/* Clear the host path of @de, as the name is gone or is now a directory */
static int vacate(struct daxfs_info *info, struct daxfs_dirent_entry *de)
{
	struct daxfs_host *host = info->host;
	u64 here = daxfs_pool_ref(info, de);
	struct daxfs_inode_entry *entry;
	char *path;
	int ret;

	entry = daxfs_tree_inode(info, le64_to_cpu(de->host));
	if (!entry)
		return -EIO;
	ret = keep_elsewhere(info, entry, de);
	if (ret)
		return ret;

	path = host_path(info, entry, here, host->path);
	if (IS_ERR(path))
		return PTR_ERR(path);
	ret = host_remove(host, path);
	/* -ENOENT: it was moved, or a kernel died before it could record it */
	if (ret && ret != -ENOENT)
		return ret;

	note_dir(info, here);
	if (daxfs_load64(&entry->host_name) == here)
		daxfs_publish64(&entry->host_name, DAXFS_HOST_NONE);
	daxfs_publish64(&de->host, 0);
	return 0;
}

static int make_dir(struct daxfs_info *info, struct daxfs_inode_entry *entry)
{
	u64 name = daxfs_load64(&entry->name);
	struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, name);
	char *path;
	u64 ino;
	int ret;

	if (!de)
		return -EIO;
	if (de->host && de->host != entry->ino) {
		ret = vacate(info, de);
		if (ret)
			return ret;
	}
	path = host_path(info, entry, name, info->host->path);
	if (IS_ERR(path))
		return PTR_ERR(path);
	ret = host_make(info->host, path, NULL, &ino);
	if (ret)
		return ret;

	note_dir(info, name);
	entry->host_ino = cpu_to_le64(ino);
	WRITE_ONCE(de->host, entry->ino);
	daxfs_publish64(&entry->host_name, name);
	/* It may be needed for a file before its own turn, or after */
	daxfs_entry_changed(entry);
	return 0;
}

/* Create a directory on the host, with the parents that are not there yet */
static int ensure_dir(struct daxfs_info *info, struct daxfs_inode_entry *dir)
{
	while (le64_to_cpu(dir->ino) != DAXFS_ROOT_INO &&
	       !daxfs_load64(&dir->host_name)) {
		struct daxfs_inode_entry *entry = dir, *parent = dir;
		int depth, ret;

		for (depth = 0; depth < PATH_MAX; depth++) {
			struct daxfs_dirent_entry *de;

			de = daxfs_tree_dirent_ref(info,
						daxfs_load64(&entry->name));
			parent = de ? daxfs_tree_inode(info,
					le64_to_cpu(de->parent_ino)) : NULL;
			if (!parent)
				return -EIO;
			if (le64_to_cpu(parent->ino) == DAXFS_ROOT_INO ||
			    daxfs_load64(&parent->host_name))
				break;
			entry = parent;
		}
		ret = make_dir(info, entry);
		if (ret)
			return ret;
	}
	return 0;
}

/* Create the host file of a new inode in the stage directory */
static int make_staged(struct daxfs_info *info, struct daxfs_inode_entry *entry)
{
	struct daxfs_host *host = info->host;
	char *path = host_path(info, entry, DAXFS_HOST_STAGED, host->path);
	struct file *file;
	int ret;
	u64 ino;

	if (S_ISLNK(le32_to_cpu(entry->mode))) {
		const char *target = daxfs_tree_get_link(info, entry);

		ret = target ? host_make(host, path, target, &ino) : -EIO;
		if (ret)
			return ret;
	} else {
		file = host_open(host, path, O_RDWR | O_CREAT | O_TRUNC, 0600);
		if (IS_ERR(file))
			return PTR_ERR(file);
		ino = host_ino(&file->f_path);
		fput(file);
		if (!ino)
			return -EIO;
	}
	note_dir(info, DAXFS_HOST_STAGED);
	entry->host_ino = cpu_to_le64(ino);
	daxfs_publish64(&entry->host_name, DAXFS_HOST_STAGED);
	return 0;
}

/*
 * Make the host file as long as the file, with zeros where it has no valid
 * data. This is the only place that raises host_valid.
 */
static int sync_size(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		     struct file *file)
{
	u64 size, valid;
	int ret;

	ret = daxfs_lock(info, &entry->lock);
	if (ret)
		return ret;
	size = daxfs_load64(&entry->size);
	valid = daxfs_load64(&entry->host_valid);

	if (i_size_read(file_inode(file)) > valid)
		ret = host_truncate(file, valid);
	if (!ret && i_size_read(file_inode(file)) != size)
		ret = host_truncate(file, size);
	if (!ret)
		daxfs_store64(&entry->host_valid, size);
	daxfs_unlock(info, &entry->lock);
	return ret;
}

struct dirty_page {
	u64 tag;
	u64 slot;
	bool flushing;
};

struct dirty_inode {
	struct daxfs_inode_entry *entry;
	u64 change;
	u64 name;	/* Before the dirty pages were collected */
	int err;

	/* See place_files() */
	struct dirty_inode *waiter;
	bool queued;
	bool placed;
};

struct flush {
	struct dirty_inode *inodes;
	size_t inode_count, inode_cap;
	struct dirty_page *pages;
	size_t page_count, page_cap;
	int err;
};

/*
 * Keep a page in its slot and mark it clean. Returns false if it is gone: a
 * write that did not change anything can have had it pinned when it was
 * collected, and the slot may have been given to another page since then.
 */
static bool start_flush(struct daxfs_info *info, struct dirty_page *page)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, page->slot);
	u64 old, cur = daxfs_load64(&s->state);

	do {
		old = cur;
		/* With the flag set, an eviction that has begun gives up */
		if (DAXFS_SLOT_STATE(old) != DAXFS_SLOT_VALID &&
		    DAXFS_SLOT_STATE(old) != DAXFS_SLOT_EVICTING)
			return false;
		cur = daxfs_cas64(&s->state, old, old | DAXFS_SLOT_FLUSHING);
	} while (cur != old);

	page->flushing = daxfs_load64(&s->tag) == page->tag;
	daxfs_change64(&s->state, page->flushing ? DAXFS_SLOT_DIRTY :
						   DAXFS_SLOT_FLUSHING, 0);
	return page->flushing;
}

static void end_flush(struct daxfs_info *info, struct dirty_page *page,
		      bool failed)
{
	if (page->flushing)
		daxfs_change64(&daxfs_cache_slot(info, page->slot)->state,
			       DAXFS_SLOT_FLUSHING,
			       failed ? DAXFS_SLOT_DIRTY : 0);
	page->flushing = false;
}

static int write_page(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      struct file *file, struct dirty_page *page)
{
	loff_t start = DAXFS_TAG_PGOFF(page->tag) << PAGE_SHIFT, pos = start;
	u64 end;
	ssize_t n;
	int ret;

	/*
	 * From here on, a change sets DIRTY again. The size is read after
	 * that: see write_some() for the other side.
	 */
	if (!start_flush(info, page))
		return 0;
	for (;;) {
		end = min_t(u64, daxfs_load64(&entry->size), start + PAGE_SIZE);
		if (end <= daxfs_load64(&entry->host_valid))
			break;
		ret = sync_size(info, entry, file);
		if (ret)
			return ret;
	}
	if (end <= start)
		return 0;
	n = kernel_write(file, daxfs_cache_data(info, page->slot), end - start,
			 &pos);
	if (n < 0)
		return n;
	return n == end - start ? 0 : -EIO;
}

/* Bring the host file of @entry up to date, wherever it is */
static int flush_file(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      struct dirty_page *pages, size_t count)
{
	struct daxfs_host *host = info->host;
	struct path path;
	struct file *file;
	size_t i, done = 0;
	int ret = 0;

	if (!daxfs_load32(&entry->nlink) && !daxfs_load64(&entry->users)) {
		for (i = 0; i < count; i++) {
			start_flush(info, &pages[i]);
			end_flush(info, &pages[i], false);
		}
		return 0;
	}

	if (!daxfs_load64(&entry->host_name))
		ret = make_staged(info, entry);
	if (ret)
		return ret;

	if (S_ISLNK(le32_to_cpu(entry->mode))) {
		/* O_PATH opens the symlink itself */
		file = open_host_file(info, entry, O_PATH, host->path);
		if (IS_ERR(file))
			return PTR_ERR(file);
		ret = apply_attrs(entry, &file->f_path);
		fput(file);
		return ret;
	}

	file = open_host_file(info, entry, O_RDWR, host->path);
	if (IS_ERR(file))
		return PTR_ERR(file);
	path = file->f_path;

	ret = sync_size(info, entry, file);
	while (!ret && done < count) {
		ret = write_page(info, entry, file, &pages[done++]);
		cond_resched();
	}
	if (!ret)
		ret = apply_attrs(entry, &path);
	if (!ret)
		ret = vfs_fsync(file, 0);
	invalidate_mapping_pages(file->f_mapping, 0, -1);
	fput(file);

	for (i = 0; i < done; i++)
		end_flush(info, &pages[i], ret);
	return ret;
}

static int cmp_inodes(const void *a, const void *b)
{
	u64 x = le64_to_cpu(((const struct dirty_inode *)a)->entry->ino);
	u64 y = le64_to_cpu(((const struct dirty_inode *)b)->entry->ino);

	return x < y ? -1 : x > y;
}

static struct dirty_inode *find_dirty(struct flush *f,
				      struct daxfs_inode_entry *entry)
{
	struct dirty_inode key = { .entry = entry };

	return bsearch(&key, f->inodes, f->inode_count, sizeof(key),
		       cmp_inodes);
}

/*
 * The host file of @entry is at @to now, and what was there is gone. This can be
 * done again if it was interrupted at any point.
 */
static void record_move(struct daxfs_info *info,
			struct daxfs_inode_entry *entry,
			struct daxfs_dirent_entry *to)
{
	u64 from = daxfs_load64(&entry->host_name);
	u64 ref = daxfs_pool_ref(info, to);
	struct daxfs_inode_entry *over = NULL;
	struct daxfs_dirent_entry *old;

	note_dir(info, from);
	note_dir(info, ref);

	if (to->host && to->host != entry->ino)
		over = daxfs_tree_inode(info, le64_to_cpu(to->host));
	if (over && daxfs_load64(&over->host_name) == ref)
		daxfs_publish64(&over->host_name, DAXFS_HOST_NONE);
	daxfs_publish64(&to->host, le64_to_cpu(entry->ino));
	old = from & 1 ? daxfs_tree_dirent_ref(info, from) : NULL;
	if (old && old != to && old->host == entry->ino)
		daxfs_publish64(&old->host, 0);
	daxfs_publish64(&entry->host_name, ref);
}

/* Rename the host file of @entry to @to, in place of what is there */
static int move_file(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		     struct daxfs_dirent_entry *to)
{
	struct daxfs_host *host = info->host;
	struct daxfs_super *super = info->super;
	u64 from = daxfs_load64(&entry->host_name);
	u64 ref = daxfs_pool_ref(info, to);
	char *from_path = host_path(info, entry, from, host->path);
	char *to_path = host_path(info, entry, ref, host->path2);
	int ret;

	if (IS_ERR(from_path) || IS_ERR(to_path))
		return IS_ERR(from_path) ? PTR_ERR(from_path) :
					   PTR_ERR(to_path);
	daxfs_store64(&super->move_to, ref);
	daxfs_publish64(&super->move_ino, le64_to_cpu(entry->ino));
	smp_mb();
	ret = host_rename(host, from_path, to_path);
	if (!ret)
		record_move(info, entry, to);
	daxfs_publish64(&super->move_ino, 0);
	return ret;
}

/*
 * If the last kernel that did the disk I/O died while it moved a file, find out
 * if the file has moved. This has to come before the first flush, as the file
 * may have another name by now, and the flush would not look for it at @move_to.
 */
static void finish_move(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 ino = daxfs_observe64(&super->move_ino);
	u64 ref = daxfs_load64(&super->move_to);
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *to;

	if (!ino)
		return;
	entry = daxfs_tree_inode(info, ino);
	to = daxfs_tree_dirent_ref(info, ref);
	if (entry && to && host_file_at(info, entry, ref, info->host->path))
		record_move(info, entry, to);
	daxfs_publish64(&super->move_ino, 0);
}

/* Is the host path @here all that a file has, until the next flush? */
static bool stays_at(struct flush *f, struct daxfs_inode_entry *entry, u64 here)
{
	struct dirty_inode *dirty;

	if (!daxfs_load32(&entry->nlink) ||
	    daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK) ||
	    daxfs_load64(&entry->host_name) != here)
		return false;
	dirty = find_dirty(f, entry);
	return !dirty || dirty->placed || dirty->err || dirty->name == here;
}

/*
 * Move a file whose data is on disk to the name it had when the flush began. If
 * it was renamed since then, it may also have been written to, and this data is
 * not on disk yet. Returns -EAGAIN if it has to wait for the next flush.
 */
static int place_file(struct daxfs_info *info, struct flush *f,
		      struct dirty_inode *dirty)
{
	struct daxfs_inode_entry *entry = dirty->entry, *parent, *over;
	struct daxfs_dirent_entry *de;
	u64 to = dirty->name, child;
	int ret;

	if (!daxfs_load32(&entry->nlink) || !to ||
	    daxfs_load64(&entry->host_name) == to ||
	    daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK))
		return 0;
	de = daxfs_tree_dirent_ref(info, to);
	if (!de)
		return -EIO;
	/* The name may belong to another file by now */
	child = daxfs_load64(&de->child);
	if (child && child != daxfs_entry_child(entry))
		return -EAGAIN;

	parent = daxfs_tree_inode(info, le64_to_cpu(de->parent_ino));
	if (!parent)
		return -EIO;
	if (!daxfs_load32(&parent->nlink))
		return -EAGAIN;
	ret = ensure_dir(info, parent);
	if (ret)
		return ret;

	if (de->host && de->host != entry->ino) {
		over = daxfs_tree_inode(info, le64_to_cpu(de->host));
		if (!over)
			return -EIO;
		/* A crash before the next flush would lose its name */
		if (stays_at(f, over, to))
			return -EAGAIN;
		ret = keep_elsewhere(info, over, de);
		if (ret)
			return ret;
	}
	return move_file(info, entry, de);
}

/*
 * ============================================================================
 * Flush
 * ============================================================================
 */

static int grow(void **array, size_t *cap, size_t count, size_t size)
{
	size_t new_cap = *cap ? *cap * 2 : 256;
	void *new;

	if (count < *cap)
		return 0;
	new = kvmalloc_array(new_cap, size, GFP_KERNEL);
	if (!new)
		return -ENOMEM;
	if (count)
		memcpy(new, *array, count * size);
	kvfree(*array);
	*array = new;
	*cap = new_cap;
	return 0;
}

static int cmp_pages(const void *a, const void *b)
{
	u64 x = ((const struct dirty_page *)a)->tag;
	u64 y = ((const struct dirty_page *)b)->tag;

	return x < y ? -1 : x > y;
}

static int collect_dirty(struct daxfs_info *info, struct flush *f)
{
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	u64 slot, change;
	int ret;

	while ((entry = daxfs_tree_next_inode(info, &iter))) {
		change = daxfs_observe64(&entry->change);
		if (change == daxfs_load64(&entry->clean))
			continue;
		ret = grow((void **)&f->inodes, &f->inode_cap, f->inode_count,
			   sizeof(*f->inodes));
		if (ret)
			return ret;
		f->inodes[f->inode_count++] = (struct dirty_inode) {
			.entry = entry, .change = change,
			.name = daxfs_observe64(&entry->name) };
	}
	sort(f->inodes, f->inode_count, sizeof(*f->inodes), cmp_inodes, NULL);

	/*
	 * Pages go last. A write sets change before it lets go of its pages, so
	 * the pages of all inodes above are found. So is all that was written
	 * before a file got the name above, and no file gets its name on the
	 * host without its data.
	 */
	for (slot = 0; slot < daxfs_slot_count(info); slot++) {
		struct daxfs_slot *s = daxfs_cache_slot(info, slot);
		u64 state = daxfs_load64(&s->state);

		if (!(slot % 1024))
			cond_resched();
		/* An eviction finds out late that a page became dirty */
		if ((DAXFS_SLOT_STATE(state) != DAXFS_SLOT_VALID &&
		     DAXFS_SLOT_STATE(state) != DAXFS_SLOT_EVICTING) ||
		    (!(state & DAXFS_SLOT_DIRTY) &&
		     !daxfs_cache_has_writers(info, slot)))
			continue;
		ret = grow((void **)&f->pages, &f->page_cap, f->page_count,
			   sizeof(*f->pages));
		if (ret)
			return ret;
		f->pages[f->page_count++] = (struct dirty_page) {
			.tag = daxfs_load64(&s->tag), .slot = slot };
	}
	sort(f->pages, f->page_count, sizeof(*f->pages), cmp_pages, NULL);
	return 0;
}

static void note_error(struct daxfs_info *info, struct flush *f,
		       struct daxfs_inode_entry *entry, int err)
{
	if (!err)
		return;
	pr_err_ratelimited("daxfs: cannot write back inode %llu: %d\n",
			   le64_to_cpu(entry->ino), err);
	f->err = err;
}

/* Write the data of every file that has a dirty page or is dirty itself */
static void flush_files(struct daxfs_info *info, struct flush *f)
{
	size_t i = 0, p = 0;

	while (i < f->inode_count || p < f->page_count) {
		u64 page_ino = p < f->page_count ?
				DAXFS_TAG_INO(f->pages[p].tag) : U64_MAX;
		u64 inode_ino = i < f->inode_count ?
				le64_to_cpu(f->inodes[i].entry->ino) : U64_MAX;
		struct dirty_inode *dirty = NULL;
		struct daxfs_inode_entry *entry;
		size_t first = p;
		int ret = 0;

		if (inode_ino <= page_ino) {
			dirty = &f->inodes[i++];
			entry = dirty->entry;
		} else {
			entry = daxfs_tree_inode(info, page_ino);
		}
		if (page_ino <= inode_ino)
			while (p < f->page_count &&
			       DAXFS_TAG_INO(f->pages[p].tag) == page_ino)
				p++;
		if (!entry)
			continue;

		if (S_ISDIR(daxfs_load32(&entry->mode))) {
			if (daxfs_load32(&entry->nlink))
				ret = ensure_dir(info, entry);
		} else {
			ret = flush_file(info, entry, f->pages + first,
					 p - first);
		}
		note_error(info, f, entry, ret);
		if (dirty)
			dirty->err = ret;
		cond_resched();
	}
}

/* The file that is where @dirty goes, if this flush may move it */
static struct dirty_inode *in_the_way(struct daxfs_info *info, struct flush *f,
				      struct dirty_inode *dirty)
{
	struct daxfs_dirent_entry *de;
	struct daxfs_inode_entry *over;

	de = dirty->name ? daxfs_tree_dirent_ref(info, dirty->name) : NULL;
	over = de && de->host ?
	       daxfs_tree_inode(info, le64_to_cpu(de->host)) : NULL;
	return over ? find_dirty(f, over) : NULL;
}

/*
 * Move files to their names, each one after the file that is in its way. Files
 * that swap names wait for each other, and then one of them goes through the
 * stage directory.
 */
static void place_files(struct daxfs_info *info, struct flush *f)
{
	size_t i;

	for (i = 0; i < f->inode_count; i++) {
		struct dirty_inode *dirty = &f->inodes[i], *last = NULL;

		while (dirty && !dirty->queued) {
			dirty->queued = true;
			dirty->waiter = last;
			last = dirty;
			dirty = in_the_way(info, f, dirty);
		}
		for (dirty = last; dirty; dirty = dirty->waiter) {
			if (!dirty->err &&
			    !S_ISDIR(daxfs_load32(&dirty->entry->mode)) &&
			    daxfs_load64(&dirty->entry->host_name)) {
				dirty->err = place_file(info, f, dirty);
				if (dirty->err != -EAGAIN)
					note_error(info, f, dirty->entry,
						   dirty->err);
			}
			dirty->placed = true;
		}
		cond_resched();
	}
}

/* Delete what has no name any more */
static void flush_deleted(struct daxfs_info *info, struct flush *f)
{
	struct daxfs_host *host = info->host;
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *de;
	bool again;

	while ((de = daxfs_tree_next_dirent(info, &iter))) {
		u64 child = daxfs_load64(&de->child);

		if (!de->host || DAXFS_CHILD_INO(child) == le64_to_cpu(de->host))
			continue;
		entry = daxfs_tree_inode(info, le64_to_cpu(de->host));
		if (!entry)
			continue;
		/* A file that has moved on leaves with place_file() */
		if (daxfs_load32(&entry->nlink) &&
		    !daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK))
			continue;
		/* Stays until the file that has the name now replaces it */
		if (child && (daxfs_load64(&entry->host_name) & 1))
			continue;
		note_error(info, f, entry, vacate(info, de));
	}

	/* A directory can only go after what was in it */
	do {
		again = false;
		iter = (struct daxfs_tree_iter) {};
		while ((entry = daxfs_tree_next_inode(info, &iter))) {
			bool dir = S_ISDIR(le32_to_cpu(entry->mode));
			char *path;
			int ret;

			if (daxfs_load64(&entry->host_name) !=
			    DAXFS_HOST_STAGED || daxfs_load32(&entry->nlink) ||
			    (!dir && daxfs_load64(&entry->users)))
				continue;
			path = host_path(info, entry, DAXFS_HOST_STAGED,
					 host->path);
			ret = host_remove(host, path);
			if (!ret || ret == -ENOENT) {
				note_dir(info, DAXFS_HOST_STAGED);
				daxfs_publish64(&entry->host_name,
						DAXFS_HOST_NONE);
				again |= dir;
			} else if (ret != -ENOTEMPTY) {
				note_error(info, f, entry, ret);
			}
		}
	} while (again);
}

/* Directories go last, as every change in them sets their time */
static void flush_dirs(struct daxfs_info *info, struct flush *f)
{
	struct daxfs_host *host = info->host;
	unsigned long ino;
	struct file *dir;
	void *unused;
	size_t i;
	int ret;

	for (i = 0; i < f->inode_count; i++)
		if (S_ISDIR(daxfs_load32(&f->inodes[i].entry->mode)))
			xa_store(&host->dirs,
				 le64_to_cpu(f->inodes[i].entry->ino),
				 xa_mk_value(1), GFP_KERNEL);

	xa_for_each(&host->dirs, ino, unused) {
		struct daxfs_inode_entry *entry = NULL;
		char *path = DAXFS_STAGE_DIR;

		if (ino) {
			entry = daxfs_tree_inode(info, ino);
			if (!entry || !daxfs_load32(&entry->nlink))
				continue;
			path = host_path(info, entry,
					 daxfs_load64(&entry->host_name),
					 host->path);
			if (IS_ERR(path))
				continue;
		}
		dir = host_open(host, path, O_RDONLY | O_DIRECTORY, 0);
		ret = PTR_ERR_OR_ZERO(dir);
		if (!ret) {
			if (entry)
				ret = apply_attrs(entry, &dir->f_path);
			if (!ret)
				ret = vfs_fsync(dir, 0);
			/* Not every filesystem can sync a directory */
			if (ret == -EINVAL)
				ret = 0;
			fput(dir);
		}
		if (ret) {
			pr_err_ratelimited("daxfs: cannot sync directory %lu: %d\n",
					   ino, ret);
			f->err = ret;
		}
	}
	xa_destroy(&host->dirs);
}

static bool reclaimable(struct daxfs_inode_entry *entry)
{
	return !daxfs_load32(&entry->nlink) && !daxfs_load64(&entry->users) &&
	       !daxfs_load64(&entry->lock) &&
	       !daxfs_load64(&entry->host_name) &&
	       !daxfs_load64(&entry->children) &&
	       !daxfs_entry_has_flag(entry, DAXFS_INODE_FREE);
}

/* Free the inodes that are neither on the host nor in use, for new files */
static void reclaim_inodes(struct daxfs_info *info)
{
	struct daxfs_tree_iter iter = {};
	struct dirty_inode *gone = NULL, *found, key;
	struct daxfs_inode_entry *entry;
	size_t count = 0, cap = 0, i;
	u64 slot;

	while ((entry = daxfs_tree_next_inode(info, &iter))) {
		if (!reclaimable(entry))
			continue;
		if (grow((void **)&gone, &cap, count, sizeof(*gone)))
			break;
		gone[count++] = (struct dirty_inode) { .entry = entry };
	}
	if (!count)
		goto out;
	sort(gone, count, sizeof(*gone), cmp_inodes, NULL);

	for (slot = 0; slot < daxfs_slot_count(info); slot++) {
		struct daxfs_slot *s = daxfs_cache_slot(info, slot);
		u64 tag = daxfs_load64(&s->tag);
		size_t lo = 0, hi = count;

		if (!(slot % 1024))
			cond_resched();
		if (DAXFS_SLOT_STATE(daxfs_load64(&s->state)) ==
		    DAXFS_SLOT_FREE)
			continue;
		found = NULL;
		while (lo < hi) {
			size_t mid = lo + (hi - lo) / 2;

			key = gone[mid];
			if (le64_to_cpu(key.entry->ino) == DAXFS_TAG_INO(tag)) {
				found = &gone[mid];
				break;
			}
			if (le64_to_cpu(key.entry->ino) < DAXFS_TAG_INO(tag))
				lo = mid + 1;
			else
				hi = mid;
		}
		if (found && !daxfs_cache_drop(info, slot, tag))
			found->err = -EBUSY;
	}

	for (i = 0; i < count; i++)
		if (!gone[i].err && reclaimable(gone[i].entry))
			daxfs_tree_free_inode(info, gone[i].entry);
out:
	kvfree(gone);
}

static void store_host_space(struct daxfs_info *info)
{
	struct kstatfs st;
	u64 scale;

	if (vfs_statfs(&info->host->root, &st))
		return;
	scale = max_t(u64, st.f_frsize ?: st.f_bsize, 1);
	daxfs_store64(&info->super->host_blocks,
		      mult_frac(st.f_blocks, scale, (u64)PAGE_SIZE));
	daxfs_store64(&info->super->host_bfree,
		      mult_frac(st.f_bfree, scale, (u64)PAGE_SIZE));
	daxfs_store64(&info->super->host_bavail,
		      mult_frac(st.f_bavail, scale, (u64)PAGE_SIZE));
}

static void flush_all(struct daxfs_info *info)
{
	u64 req = daxfs_load64(&info->super->sync_req);
	struct flush f = {};
	size_t i;
	int ret;

	/* What was changed before the request must be seen below */
	smp_mb();

	f.err = collect_dirty(info, &f);
	if (f.err)
		goto out;

	flush_files(info, &f);
	place_files(info, &f);
	flush_deleted(info, &f);
	flush_dirs(info, &f);

	ret = f.err;
	for (i = 0; i < f.inode_count; i++)
		if (!f.inodes[i].err &&
		    !(ret && S_ISDIR(daxfs_load32(&f.inodes[i].entry->mode))))
			daxfs_store64(&f.inodes[i].entry->clean,
				      f.inodes[i].change);
	/* A deleted directory goes after its names */
	daxfs_tree_reclaim_names(info);
	reclaim_inodes(info);
	store_host_space(info);
out:
	if (f.err)
		daxfs_store64(&info->super->sync_failed, req);
	smp_wmb();
	daxfs_publish64(&info->super->sync_done, req);
	kvfree(f.inodes);
	kvfree(f.pages);
}

static bool sync_requested(struct daxfs_info *info)
{
	return daxfs_load64(&info->super->sync_req) !=
	       daxfs_load64(&info->super->sync_done);
}

static int run_flush(void *arg)
{
	struct daxfs_info *info = arg;
	unsigned long last = jiffies;

	while (!kthread_should_stop()) {
		if (!daxfs_fenced(info) &&
		    (sync_requested(info) ||
		     time_after(jiffies, last + FLUSH_INTERVAL))) {
			flush_all(info);
			last = jiffies;
			continue;
		}
		/* Kernels other than this one cannot wake the thread */
		wait_event_interruptible_timeout(info->flush_wait,
				kthread_should_stop() || sync_requested(info),
				msecs_to_jiffies(2));
	}

	if (!daxfs_fenced(info))
		flush_all(info);
	return 0;
}

/*
 * Have everything that has changed until now written to the host directory.
 * Returns -EIO if that fails, or if there is nobody to do it.
 */
int daxfs_sync(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 req;

	if (!daxfs_storage_alive(info))
		return -EIO;
	req = daxfs_add64(&super->sync_req, 1);
	if (info->host)
		wake_up(&info->flush_wait);

	while (daxfs_observe64(&super->sync_done) < req) {
		if (!daxfs_storage_alive(info))
			return -EIO;
		if (fatal_signal_pending(current))
			return -EINTR;
		usleep_range(50, 200);
	}
	return daxfs_load64(&super->sync_failed) >= req ? -EIO : 0;
}

/*
 * Wait until there is something on @stack, which is free_inode or free_name.
 * Returns false if there is nothing to wait for, or not until @deadline. Do
 * not call it with info->srcu or a lock held.
 */
bool daxfs_wait_reclaim(struct daxfs_info *info, const __le64 *stack,
			unsigned long deadline)
{
	while (time_before(jiffies, deadline)) {
		if (daxfs_sync(info))
			return false;
		if (daxfs_load64(stack) & DAXFS_FREE_REF_MASK)
			return true;
		if (!daxfs_load64(&info->super->retired))
			break;
		do {
			if (fatal_signal_pending(current))
				return false;
			msleep(20);
		} while (!daxfs_names_unseen(info) &&
			 time_before(jiffies, deadline));
	}
	pr_warn_ratelimited("daxfs: no room for more names and inodes, see -i of mkdaxfs\n");
	return false;
}

/*
 * ============================================================================
 * Start and stop
 * ============================================================================
 */

static void free_host(struct daxfs_info *info)
{
	struct daxfs_host *host = info->host;

	info->host = NULL;
	path_put(&host->root);
	xa_destroy(&host->dirs);
	if (host->path)
		__putname(host->path);
	if (host->path2)
		__putname(host->path2);
	kfree(host);
	/* Files of a kernel thread are closed later, and keep the host busy */
	flush_delayed_fput();
}

/* Take the storage lease, with @path as the host directory */
int daxfs_host_start(struct daxfs_info *info, const char *path)
{
	char stage[] = DAXFS_STAGE_DIR;
	struct daxfs_host *host;
	u64 owner;
	int ret;

	if (info->host)
		return -EBUSY;

	host = kzalloc(sizeof(*host), GFP_KERNEL);
	if (!host)
		return -ENOMEM;
	xa_init(&host->dirs);
	ret = kern_path(path, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &host->root);
	if (ret) {
		pr_err("daxfs: cannot open '%s': %d\n", path, ret);
		kfree(host);
		return ret;
	}
	info->host = host;
	host->path = __getname();
	host->path2 = __getname();
	if (!host->path || !host->path2) {
		ret = -ENOMEM;
		goto fail;
	}

	owner = daxfs_cas64(&info->super->storage, 0, info->id);
	if (owner) {
		pr_err("daxfs: participant %u already does the disk I/O; declare it dead if its kernel has stopped, or mount with the recover option after a reboot\n",
		       DAXFS_ID_IDX(owner));
		ret = -EBUSY;
		goto fail;
	}

	ret = host_make(host, stage, NULL, NULL);
	if (ret) {
		pr_err("daxfs: cannot create '%s/%s': %d\n", path, stage, ret);
		goto fail_lease;
	}
	finish_move(info);
	store_host_space(info);
	/* The last one may have died between retiring names and this */
	daxfs_add64(&info->super->name_epoch, 1);

	host->fill_thread = kthread_run(daxfs_run_fill, info, "daxfs-fill");
	if (IS_ERR(host->fill_thread)) {
		ret = PTR_ERR(host->fill_thread);
		goto fail_lease;
	}
	host->flush_thread = kthread_run(run_flush, info, "daxfs-flush");
	if (IS_ERR(host->flush_thread)) {
		ret = PTR_ERR(host->flush_thread);
		kthread_stop(host->fill_thread);
		goto fail_lease;
	}
	return 0;

fail_lease:
	daxfs_cas64(&info->super->storage, info->id, 0);
fail:
	free_host(info);
	return ret;
}

/* Flush everything and give up the storage lease */
void daxfs_host_stop(struct daxfs_info *info)
{
	char stage[] = DAXFS_STAGE_DIR;

	if (!info->host)
		return;

	kthread_stop(info->host->flush_thread);
	kthread_stop(info->host->fill_thread);
	/* Stays if there are files in it */
	if (!daxfs_fenced(info))
		host_remove(info->host, stage);
	daxfs_cas64(&info->super->storage, info->id, 0);
	free_host(info);
}
