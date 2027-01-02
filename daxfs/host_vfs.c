// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs storage: changes to the host directory by path, relative to its root
 *
 * All of these take a path that they may write to, but do not change in the
 * end.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include "host.h"

static struct dentry *host_lookup(struct dentry *parent, const char *name)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr q = QSTR_INIT(name, strlen(name));

	return lookup_noperm(&q, parent);
#else
	return lookup_one_len(name, parent, strlen(name));
#endif
}

/* Uses up the reference to @dentry */
static int host_vfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			  struct dentry *dentry, umode_t mode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	dentry = vfs_mkdir(idmap, dir, dentry, mode, NULL);
#else
	dentry = vfs_mkdir(idmap, dir, dentry, mode);
#endif
	if (IS_ERR(dentry)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
		/* A failed call unlocks the parent, unlike all others */
		inode_lock_nested(dir, I_MUTEX_PARENT);
#endif
		return PTR_ERR(dentry);
	}
	dput(dentry);
	return 0;
#else
	int ret = vfs_mkdir(idmap, dir, dentry, mode);

	dput(dentry);
	return ret;
#endif
}

static int host_vfs_symlink(struct mnt_idmap *idmap, struct inode *dir,
			    struct dentry *dentry, const char *target)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	return vfs_symlink(idmap, dir, dentry, target, NULL);
#else
	return vfs_symlink(idmap, dir, dentry, target);
#endif
}

static int host_vfs_rmdir(struct mnt_idmap *idmap, struct inode *dir,
			  struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	return vfs_rmdir(idmap, dir, dentry, NULL);
#else
	return vfs_rmdir(idmap, dir, dentry);
#endif
}

static int host_vfs_rename(struct mnt_idmap *idmap,
			   struct dentry *old_parent, struct dentry *old,
			   struct dentry *new_parent, struct dentry *new)
{
	struct renamedata rd = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		.mnt_idmap	= idmap,
#else
		.old_mnt_idmap	= idmap,
		.new_mnt_idmap	= idmap,
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
		.old_parent	= old_parent,
		.new_parent	= new_parent,
#else
		.old_dir	= d_inode(old_parent),
		.new_dir	= d_inode(new_parent),
#endif
		.old_dentry	= old,
		.new_dentry	= new,
	};

	return vfs_rename(&rd);
}

/*
 * The path comes from the region, which other kernels can write to. The tree has
 * no mounts, symlinks to directories or special files on the way to a file, so
 * a path that leads to one is wrong. Merely opening a device could do harm.
 */
struct file *host_open(struct daxfs_host *host, const char *path, int flags)
{
	struct path found;
	struct file *file;
	int ret;

	ret = vfs_path_lookup(host->root.dentry, host->root.mnt, path,
			      LOOKUP_NO_SYMLINKS | LOOKUP_NO_XDEV, &found);
	if (ret)
		return ERR_PTR(ret);
	if (d_is_special(found.dentry))
		file = ERR_PTR(-EIO);
	else
		file = file_open_root(&found, "",
				      flags | O_NOFOLLOW | O_LARGEFILE, 0);
	path_put(&found);
	return file;
}

u64 host_ino(const struct path *path)
{
	struct kstat stat;

	if (vfs_getattr(path, &stat, STATX_INO, AT_STATX_SYNC_AS_STAT))
		return 0;
	return stat.ino;
}

/* Open the directory that @path is in, and point @path at the last part */
static struct file *open_parent(struct daxfs_host *host, char **path)
{
	char *slash = strrchr(*path, '/');
	struct file *dir;

	if (!slash)
		return host_open(host, ".", O_RDONLY | O_DIRECTORY);
	*slash = '\0';
	dir = host_open(host, *path, O_RDONLY | O_DIRECTORY);
	*slash = '/';
	*path = slash + 1;
	return dir;
}

static u64 dentry_ino(struct daxfs_host *host, struct dentry *dentry)
{
	return host_ino(&(struct path) { .mnt = host->root.mnt,
					 .dentry = dentry });
}

/*
 * Inode number of what is at @path, 0 if there is nothing. Sets @is_dir to whether
 * it is a directory.
 */
u64 host_ino_at(struct daxfs_host *host, char *path, bool *is_dir)
{
	struct file *dir = open_parent(host, &path);
	struct dentry *dentry;
	u64 ino = 0;

	if (IS_ERR(dir))
		return 0;
	inode_lock_nested(file_inode(dir), I_MUTEX_PARENT);
	dentry = host_lookup(dir->f_path.dentry, path);
	inode_unlock(file_inode(dir));
	if (!IS_ERR(dentry)) {
		if (d_really_is_positive(dentry))
			ino = dentry_ino(host, dentry);
		*is_dir = d_is_dir(dentry);
		dput(dentry);
	}
	fput(dir);
	return ino;
}

/* A name in a directory that is locked to change it */
struct host_change {
	struct file *dir;
	const char *name;
	struct dentry *dentry;
};

static void end_change(struct daxfs_host *host, struct host_change *c)
{
	if (!IS_ERR(c->dentry))
		dput(c->dentry);
	inode_unlock(file_inode(c->dir));
	mnt_drop_write(host->root.mnt);
	fput(c->dir);
}

/* Look up @path to change what is there. Call end_change() if this succeeds. */
static int begin_change(struct daxfs_host *host, char *path,
			struct host_change *c)
{
	int ret;

	c->dir = open_parent(host, &path);
	if (IS_ERR(c->dir))
		return PTR_ERR(c->dir);
	ret = mnt_want_write(host->root.mnt);
	if (ret) {
		fput(c->dir);
		return ret;
	}

	inode_lock_nested(file_inode(c->dir), I_MUTEX_PARENT);
	c->name = path;
	c->dentry = host_lookup(c->dir->f_path.dentry, path);
	ret = PTR_ERR_OR_ZERO(c->dentry);
	if (ret)
		end_change(host, c);
	return ret;
}

/* Create a directory or a symlink. Returns its inode number in @ino. */
int host_make(struct daxfs_host *host, char *path, const char *target,
	      u64 *ino)
{
	struct mnt_idmap *idmap = mnt_idmap(host->root.mnt);
	struct host_change c;
	int ret;

	ret = begin_change(host, path, &c);
	if (ret)
		return ret;

	if (d_really_is_positive(c.dentry)) {
		/* Made by a kernel that died before it could record it */
		ret = target ? d_is_symlink(c.dentry) : d_is_dir(c.dentry);
		ret = ret ? 0 : -EEXIST;
	} else if (target) {
		ret = host_vfs_symlink(idmap, file_inode(c.dir), c.dentry,
				       target);
	} else {
		ret = host_vfs_mkdir(idmap, file_inode(c.dir), dget(c.dentry),
				     0700);
	}

	if (!ret && ino) {
		/* The one from before need not be what was made */
		dput(c.dentry);
		c.dentry = host_lookup(c.dir->f_path.dentry, c.name);
		ret = PTR_ERR_OR_ZERO(c.dentry);
		if (!ret) {
			*ino = dentry_ino(host, c.dentry);
			ret = *ino ? 0 : -EIO;
		}
	}
	end_change(host, &c);
	return ret;
}

int host_remove(struct daxfs_host *host, char *path)
{
	struct mnt_idmap *idmap = mnt_idmap(host->root.mnt);
	struct host_change c;
	int ret;

	ret = begin_change(host, path, &c);
	if (ret)
		return ret;
	if (d_really_is_negative(c.dentry))
		ret = -ENOENT;
	else if (d_is_dir(c.dentry))
		ret = host_vfs_rmdir(idmap, file_inode(c.dir), c.dentry);
	else
		ret = vfs_unlink(idmap, file_inode(c.dir), c.dentry, NULL);
	end_change(host, &c);
	return ret;
}

/* Create an empty file, in place of one that is there already */
struct file *host_create(struct daxfs_host *host, char *path)
{
	char *name = path;
	struct file *dir, *file;
	int ret;

	dir = open_parent(host, &name);
	if (IS_ERR(dir))
		return dir;
	do {
		file = file_open_root(&dir->f_path, name,
				      O_RDWR | O_CREAT | O_EXCL | O_LARGEFILE,
				      0600);
		if (file != ERR_PTR(-EEXIST))
			break;
		/* Made by a kernel that died before it could record it */
		ret = host_remove(host, path);
	} while (!ret);
	fput(dir);
	return file;
}

int host_rename(struct daxfs_host *host, char *from, char *to)
{
	struct file *old_dir, *new_dir;
	struct dentry *old = NULL, *new = NULL;
	struct super_block *sb = host->root.mnt->mnt_sb;
	struct inode *a, *b;
	int ret;

	old_dir = open_parent(host, &from);
	if (IS_ERR(old_dir))
		return PTR_ERR(old_dir);
	new_dir = open_parent(host, &to);
	if (IS_ERR(new_dir)) {
		fput(old_dir);
		return PTR_ERR(new_dir);
	}

	ret = mnt_want_write(host->root.mnt);
	if (ret)
		goto out_dirs;

	/* lock_rename() is no longer there for modules */
	a = file_inode(old_dir);
	b = file_inode(new_dir);
	if (a != b) {
		mutex_lock(&sb->s_vfs_rename_mutex);
		/* The lower one must not be first if one is in the other */
		if (is_subdir(old_dir->f_path.dentry, new_dir->f_path.dentry))
			swap(a, b);
		inode_lock_nested(a, I_MUTEX_PARENT);
		inode_lock_nested(b, I_MUTEX_PARENT2);
	} else {
		inode_lock_nested(a, I_MUTEX_PARENT);
	}

	old = host_lookup(old_dir->f_path.dentry, from);
	ret = PTR_ERR_OR_ZERO(old);
	if (ret)
		goto out;
	if (d_really_is_negative(old)) {
		ret = -ENOENT;
		goto out_old;
	}
	new = host_lookup(new_dir->f_path.dentry, to);
	ret = PTR_ERR_OR_ZERO(new);
	if (!ret) {
		/* A rename between two names of one file would keep both */
		if (d_inode(old) == d_inode(new))
			ret = vfs_unlink(mnt_idmap(host->root.mnt),
					 file_inode(old_dir), old, NULL);
		else
			ret = host_vfs_rename(mnt_idmap(host->root.mnt),
					      old_dir->f_path.dentry, old,
					      new_dir->f_path.dentry, new);
		dput(new);
	}
out_old:
	dput(old);
out:
	inode_unlock(a);
	if (a != b) {
		inode_unlock(b);
		mutex_unlock(&sb->s_vfs_rename_mutex);
	}
	mnt_drop_write(host->root.mnt);
out_dirs:
	fput(new_dir);
	fput(old_dir);
	return ret;
}

/* Give @file another name. It is fine if it has that name already. */
int host_link(struct daxfs_host *host, struct file *file, char *path)
{
	struct host_change c;
	int ret;

	ret = begin_change(host, path, &c);
	if (ret)
		return ret;
	if (d_really_is_negative(c.dentry))
		ret = vfs_link(file->f_path.dentry, mnt_idmap(host->root.mnt),
			       file_inode(c.dir), c.dentry, NULL);
	else if (dentry_ino(host, c.dentry) != host_ino(&file->f_path))
		ret = -EEXIST;
	end_change(host, &c);
	return ret;
}

int host_setattr(const struct path *path, struct iattr *attr)
{
	struct inode *inode = d_inode(path->dentry);
	int ret;

	ret = mnt_want_write(path->mnt);
	if (ret)
		return ret;
	attr->ia_valid |= ATTR_FORCE;
	inode_lock(inode);
	ret = notify_change(mnt_idmap(path->mnt), path->dentry, attr, NULL);
	inode_unlock(inode);
	mnt_drop_write(path->mnt);
	return ret;
}

int host_truncate(struct file *file, loff_t size)
{
	struct iattr attr = {
		.ia_valid = ATTR_SIZE | ATTR_MTIME | ATTR_CTIME,
		.ia_size = size,
	};

	return host_setattr(&file->f_path, &attr);
}
