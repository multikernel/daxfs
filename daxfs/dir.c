// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs directory operations
 *
 * Each operation locks every inode it changes, directories included, and then
 * checks that the names still are what the VFS thinks.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/namei.h>
#include "daxfs.h"

/*
 * Per-dentry local-mutation sequence stored in dentry->d_fsdata (initialized
 * to NULL/0 by __d_alloc()). An odd value means a local directory operation
 * (create, mkdir, symlink or rename) is between updating the tree
 * and finishing the dcache update (d_instantiate() / d_move()) on @dentry.
 * Parent i_rwsem (and lock_rename() for rename) serializes writers on any
 * given dentry, while daxfs_d_revalidate_common() reads locklessly.
 */
static inline unsigned long daxfs_dentry_seq_read(const struct dentry *dentry)
{
	unsigned long seq = (unsigned long)READ_ONCE(dentry->d_fsdata);

	/*
	 * Order sampling the sequence before reading dentry/tree state.
	 * Pairs with smp_wmb() in daxfs_dentry_update_end().
	 */
	smp_rmb();
	return seq;
}

static inline bool daxfs_dentry_seq_changed(const struct dentry *dentry,
					    unsigned long seq)
{
	/*
	 * Order reading dentry/tree state before re-sampling the sequence.
	 * Pairs with smp_wmb() in daxfs_dentry_update_begin().
	 */
	smp_rmb();
	return (unsigned long)READ_ONCE(dentry->d_fsdata) != seq;
}

static inline void daxfs_dentry_update_begin(struct dentry *dentry)
{
	unsigned long seq = (unsigned long)READ_ONCE(dentry->d_fsdata);

	WRITE_ONCE(dentry->d_fsdata, (void *)(seq + 1));
	/*
	 * Order marking @dentry odd before mutating the tree so a
	 * concurrent daxfs_d_revalidate_common() observes the local update
	 * before the tree change. Pairs with smp_rmb() in
	 * daxfs_dentry_seq_changed().
	 */
	smp_wmb();
}

static inline void daxfs_dentry_update_end(struct dentry *dentry)
{
	unsigned long seq = (unsigned long)READ_ONCE(dentry->d_fsdata);

	/*
	 * Order the dcache update (d_instantiate() / d_move()) before clearing
	 * the odd mark so a reader observing the new even sequence also sees
	 * the updated dentry state. Pairs with smp_rmb() in
	 * daxfs_dentry_seq_read().
	 */
	smp_wmb();
	WRITE_ONCE(dentry->d_fsdata, (void *)(seq + 1));
}

static struct daxfs_inode_entry *inode_entry(struct inode *inode)
{
	return inode ? DAXFS_I(inode)->entry : NULL;
}

/* The host keeps files there that have no place of their own */
static bool name_reserved(struct inode *dir, const struct qstr *name)
{
	return dir->i_ino == DAXFS_ROOT_INO &&
	       name->len == strlen(DAXFS_STAGE_DIR) &&
	       !memcmp(name->name, DAXFS_STAGE_DIR, name->len);
}

static struct dentry *daxfs_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_dirent_entry *de;
	struct inode *inode;
	u64 child;
	int idx;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	idx = srcu_read_lock(&info->srcu);
	do {
		de = daxfs_tree_lookup(info, dir->i_ino, dentry->d_name.name,
				       dentry->d_name.len);
		child = de ? daxfs_observe64(&de->child) : DAXFS_CHILD_NONE;
		inode = child ? daxfs_iget(dir->i_sb, child) : NULL;
		/* If the inode is gone, the name is or will be as well */
	} while (inode == ERR_PTR(-ESTALE) &&
		 daxfs_load64(&de->child) != child);
	srcu_read_unlock(&info->srcu, idx);

	return d_splice_alias(inode, dentry);
}

/*
 * Make a new inode and give it a name. The inode is locked until the name
 * points to it, so that recovery looks at it if this kernel dies.
 */
static int try_new_inode(struct inode *dir, struct dentry *dentry, umode_t mode,
			 const char *target, unsigned long deadline)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_inode_entry *parent = DAXFS_I(dir)->entry, *entry;
	struct daxfs_dirent_entry *de;
	struct inode *inode;
	int ret, idx;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;
	if (name_reserved(dir, &dentry->d_name))
		return -EPERM;

	if (unlikely(daxfs_fenced(info)))
		return -EIO;
	entry = daxfs_tree_alloc_inode(info);
	while (entry == ERR_PTR(-ENOSPC) &&
	       daxfs_wait_reclaim(info, &info->super->free_inode, deadline))
		entry = daxfs_tree_alloc_inode(info);
	if (IS_ERR(entry))
		return PTR_ERR(entry);

	entry->mode = cpu_to_le32(mode);
	entry->uid = cpu_to_le32(from_kuid(&init_user_ns, current_fsuid()));
	entry->gid = cpu_to_le32(from_kgid(&init_user_ns, current_fsgid()));
	entry->size = 0;
	entry->mtime = daxfs_encode_time(current_time(dir));
	entry->ctime = entry->mtime;
	entry->flock = 0;
	if (target) {
		ret = daxfs_tree_set_link(info, entry, target, strlen(target));
		if (ret)
			goto fail;
	}
	smp_wmb();
	daxfs_store32(&entry->nlink, 1);

	inode = daxfs_iget(dir->i_sb, daxfs_entry_child(entry));
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		goto fail;
	}

	ret = daxfs_lock(info, &parent->lock);
	if (ret)
		goto fail_inode;
	idx = srcu_read_lock(&info->srcu);
	if (!daxfs_load32(&parent->nlink)) {
		ret = -ENOENT;
		goto fail_locked;
	}
	de = daxfs_tree_get_name(info, parent, &dentry->d_name);
	if (IS_ERR(de)) {
		ret = PTR_ERR(de);
		goto fail_locked;
	}
	if (daxfs_load64(&de->child)) {
		ret = -EEXIST;
		goto fail_locked;
	}

	daxfs_store64(&entry->name, daxfs_pool_ref(info, de));
	/*
	 * Mark @dentry until it has the inode, so that a concurrent
	 * daxfs_d_revalidate() does not find it stale.
	 */
	daxfs_dentry_update_begin(dentry);
	daxfs_publish64(&de->child, daxfs_entry_child(entry));
	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);
	daxfs_entry_changed(entry);
	srcu_read_unlock(&info->srcu, idx);
	daxfs_unlock(info, &parent->lock);
	daxfs_unlock(info, &entry->lock);
	d_instantiate(dentry, inode);
	daxfs_dentry_update_end(dentry);

	daxfs_refresh_inode(dir);
	return 0;

fail_locked:
	srcu_read_unlock(&info->srcu, idx);
	daxfs_unlock(info, &parent->lock);
fail_inode:
	daxfs_store32(&entry->nlink, 0);
	daxfs_unlock(info, &entry->lock);
	clear_nlink(inode);
	iput(inode);
	return ret;
fail:
	daxfs_store32(&entry->nlink, 0);
	daxfs_unlock(info, &entry->lock);
	return ret;
}

static int new_inode_at(struct inode *dir, struct dentry *dentry, umode_t mode,
			const char *target)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	unsigned long deadline = jiffies + DAXFS_RECLAIM_TIMEOUT;
	int ret;

	do {
		ret = try_new_inode(dir, dentry, mode, target, deadline);
	} while (ret == -EAGAIN &&
		 daxfs_wait_reclaim(info, &info->super->free_name, deadline));
	return ret == -EAGAIN ? -ENOSPC : ret;
}

static int daxfs_create(struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *dentry, umode_t mode, bool excl)
{
	int ret = new_inode_at(dir, dentry, mode | S_IFREG, NULL);

	/* Without O_EXCL, have the VFS look up and open the winner's */
	return ret == -EEXIST && !excl ? -ESTALE : ret;
}

/* Linux 6.15 changed the return type, with NULL for success */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
static struct dentry *daxfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				  struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(new_inode_at(dir, dentry, mode | S_IFDIR, NULL));
}
#else
static int daxfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *dentry, umode_t mode)
{
	return new_inode_at(dir, dentry, mode | S_IFDIR, NULL);
}
#endif

static int daxfs_symlink(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, const char *target)
{
	return new_inode_at(dir, dentry, S_IFLNK | 0777, target);
}

/* Account for a name of @inode that is gone. The inode must be locked. */
static void drop_link(struct daxfs_info *info, struct inode *inode)
{
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	u32 nlink = daxfs_load32(&entry->nlink);

	if (!WARN_ON_ONCE(!nlink))
		daxfs_store32(&entry->nlink, nlink - 1);
	daxfs_touch(inode, ATTR_CTIME);
	if (nlink <= 1)
		daxfs_add64(&info->super->unlink_count, 1);
}

/* Returns the error for a name that should point at @want and does not */
static int name_changed(u64 child, u64 want)
{
	if (child == want)
		return 0;
	return child ? -ESTALE : -ENOENT;
}

static int daxfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct inode *inode = d_inode(dentry);
	struct daxfs_inode_entry *locks[] = {
		inode_entry(dir), inode_entry(inode),
	};
	struct daxfs_dirent_entry *de;
	int ret, idx;

	ret = daxfs_lock_inodes(info, locks, ARRAY_SIZE(locks));
	if (ret)
		return ret;

	idx = srcu_read_lock(&info->srcu);
	de = daxfs_tree_lookup(info, dir->i_ino, dentry->d_name.name,
			       dentry->d_name.len);
	ret = de ? name_changed(daxfs_load64(&de->child),
				daxfs_entry_child(inode_entry(inode))) :
		   -ENOENT;
	if (!ret && S_ISDIR(inode->i_mode) &&
	    !daxfs_tree_dir_empty(info, inode_entry(inode)))
		ret = -ENOTEMPTY;
	if (!ret) {
		daxfs_publish64(&de->child, DAXFS_CHILD_NONE);
		drop_link(info, inode);
		daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);
	}
	srcu_read_unlock(&info->srcu, idx);

	daxfs_unlock_inodes(info, locks, ARRAY_SIZE(locks));
	daxfs_refresh_inode(inode);
	daxfs_refresh_inode(dir);
	return ret;
}

/*
 * Only files and symlinks move, and only those with a single name. So the
 * path of everything else stays the same, and the flush can read where a file
 * belongs in one step.
 *
 * At no time is a new name that exists missing. Programs commit a file by
 * renaming it over the last version, and rely on this.
 */
static int try_rename(struct inode *old_dir, struct dentry *old_dentry,
		      struct inode *new_dir, struct dentry *new_dentry,
		      unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(old_dir->i_sb);
	struct inode *inode = d_inode(old_dentry);
	struct inode *target = d_inode(new_dentry);
	struct daxfs_inode_entry *entry = inode_entry(inode);
	struct daxfs_inode_entry *locks[] = {
		inode_entry(old_dir), inode_entry(new_dir), entry,
		inode_entry(target),
	};
	u64 child = daxfs_entry_child(entry);
	u64 replaced = target ? daxfs_entry_child(inode_entry(target)) :
				DAXFS_CHILD_NONE;
	struct daxfs_dirent_entry *from, *to;
	int ret;

	if (flags & ~RENAME_NOREPLACE)
		return -EINVAL;
	if (new_dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;
	if (S_ISDIR(inode->i_mode) ||
	    daxfs_entry_has_flag(entry, DAXFS_INODE_HARDLINK))
		return -EXDEV;
	if (target && (flags & RENAME_NOREPLACE))
		return -EEXIST;
	if (name_reserved(new_dir, &new_dentry->d_name))
		return -EPERM;

	ret = daxfs_lock_inodes(info, locks, ARRAY_SIZE(locks));
	if (ret)
		return ret;

	ret = -ENOENT;
	if (!daxfs_load32(&inode_entry(new_dir)->nlink))
		goto out_unlock;
	from = daxfs_tree_lookup(info, old_dir->i_ino, old_dentry->d_name.name,
				 old_dentry->d_name.len);
	if (!from)
		goto out_unlock;
	ret = name_changed(daxfs_load64(&from->child), child);
	if (ret)
		goto out_unlock;
	to = daxfs_tree_get_name(info, inode_entry(new_dir),
				 &new_dentry->d_name);
	if (IS_ERR(to)) {
		ret = PTR_ERR(to);
		goto out_unlock;
	}
	if (daxfs_load64(&to->child) != replaced) {
		/* Have the VFS look again, unless the name must not exist */
		ret = flags & RENAME_NOREPLACE ? -EEXIST : -ESTALE;
		goto out_unlock;
	}

	daxfs_dentry_update_begin(old_dentry);
	daxfs_dentry_update_begin(new_dentry);

	/* With next_name set, recovery can finish this from any point */
	daxfs_publish64(&entry->next_name, daxfs_pool_ref(info, to));
	smp_wmb();
	daxfs_publish64(&to->child, child);
	daxfs_publish64(&from->child, DAXFS_CHILD_NONE);
	daxfs_publish64(&entry->name, daxfs_pool_ref(info, to));
	daxfs_publish64(&entry->next_name, DAXFS_REF_NONE);

	if (target)
		drop_link(info, target);
	daxfs_touch(inode, ATTR_CTIME);
	daxfs_touch(old_dir, ATTR_MTIME | ATTR_CTIME);
	if (new_dir != old_dir)
		daxfs_touch(new_dir, ATTR_MTIME | ATTR_CTIME);
	daxfs_unlock_inodes(info, locks, ARRAY_SIZE(locks));

	/*
	 * Move the dentries before the marks are cleared
	 * (FS_RENAME_DOES_D_MOVE), or daxfs_d_revalidate() could find the old
	 * name gone while old_dentry still has it, and detach its submounts.
	 */
	d_move(old_dentry, new_dentry);
	daxfs_dentry_update_end(new_dentry);
	daxfs_dentry_update_end(old_dentry);

	if (target)
		daxfs_refresh_inode(target);
	daxfs_refresh_inode(inode);
	daxfs_refresh_inode(old_dir);
	daxfs_refresh_inode(new_dir);
	return 0;

out_unlock:
	daxfs_unlock_inodes(info, locks, ARRAY_SIZE(locks));
	return ret;
}

static int daxfs_rename(struct mnt_idmap *idmap, struct inode *old_dir,
			struct dentry *old_dentry, struct inode *new_dir,
			struct dentry *new_dentry, unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(old_dir->i_sb);
	unsigned long deadline = jiffies + DAXFS_RECLAIM_TIMEOUT;
	int ret, idx;

	do {
		idx = srcu_read_lock(&info->srcu);
		ret = try_rename(old_dir, old_dentry, new_dir, new_dentry,
				 flags);
		srcu_read_unlock(&info->srcu, idx);
	} while (ret == -EAGAIN &&
		 daxfs_wait_reclaim(info, &info->super->free_name, deadline));
	return ret == -EAGAIN ? -ENOSPC : ret;
}

static int daxfs_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	int ret, idx;

	if (!dir_emit_dots(file, ctx))
		return 0;
	idx = srcu_read_lock(&info->srcu);
	ret = daxfs_tree_iterate(info, DAXFS_I(dir)->entry, ctx);
	srcu_read_unlock(&info->srcu, idx);
	return ret;
}

const struct inode_operations daxfs_dir_inode_ops = {
	.lookup		= daxfs_lookup,
	.create		= daxfs_create,
	.mkdir		= daxfs_mkdir,
	.unlink		= daxfs_unlink,
	.rmdir		= daxfs_unlink,
	.rename		= daxfs_rename,
	.symlink	= daxfs_symlink,
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
	.permission	= daxfs_permission,
};

const struct file_operations daxfs_dir_ops = {
	.iterate_shared	= daxfs_iterate,
	.read		= generic_read_dir,
	.llseek		= generic_file_llseek,
	.fsync		= daxfs_fsync,
	.unlocked_ioctl	= daxfs_ioctl,
};

static int daxfs_d_revalidate_common(struct inode *dir,
				     const struct qstr *name,
				     struct dentry *dentry,
				     unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_dirent_entry *de;
	struct inode *inode;
	unsigned long seq;
	u64 child, want;
	int idx;

	if (READ_ONCE(dentry->d_parent) == dentry)
		return 1;

retry:
	/*
	 * Pair with daxfs_dentry_update_{begin,end}() around local tree and
	 * dcache updates on @dentry. Never spin because writers hold i_rwsem
	 * and may be preempted; trust the dcache only while a local change on
	 * this dentry is in progress.
	 */
	seq = daxfs_dentry_seq_read(dentry);
	if (unlikely(seq & 1))
		return 1;

	if (flags & LOOKUP_RCU) {
		inode = d_inode_rcu(dentry);
	} else {
		spin_lock(&dentry->d_lock);
		if (d_unhashed(dentry)) {
			spin_unlock(&dentry->d_lock);
			return 0;
		}
		/*
		 * A local rename may have completed d_move() after
		 * __d_lookup() found this dentry under (dir, name). Never
		 * return 0 for a moved dentry: d_invalidate() would drop it
		 * at its new name and detach any submounts under it.
		 */
		if (d_inode(dentry->d_parent) != dir ||
		    dentry->d_name.len != name->len ||
		    memcmp(dentry->d_name.name, name->name, name->len) != 0) {
			spin_unlock(&dentry->d_lock);
			return 1;
		}
		inode = d_inode(dentry);
		spin_unlock(&dentry->d_lock);
	}

	if (name->len > DAXFS_NAME_MAX) {
		if (!inode)
			return 1;
		if (flags & LOOKUP_RCU)
			return -ECHILD;
		if (unlikely(daxfs_dentry_seq_changed(dentry, seq)))
			goto retry;
		return 0;
	}

	idx = srcu_read_lock(&info->srcu);
	de = daxfs_tree_lookup(info, dir->i_ino, name->name, name->len);
	child = de ? daxfs_observe64(&de->child) : DAXFS_CHILD_NONE;
	srcu_read_unlock(&info->srcu, idx);
	want = inode ? DAXFS_CHILD_MAKE(inode->i_mode, inode->i_generation,
					inode->i_ino) : DAXFS_CHILD_NONE;
	if (child == want)
		return 1;

	if (flags & LOOKUP_RCU)
		return -ECHILD;

	/*
	 * A local change on @dentry overlapped this check; recheck before
	 * returning 0 so we neither invalidate a dentry mid-update nor hide
	 * a remote change that followed.
	 */
	if (unlikely(daxfs_dentry_seq_changed(dentry, seq)))
		goto retry;

	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static int daxfs_d_revalidate(struct inode *dir, const struct qstr *name,
			      struct dentry *dentry, unsigned int flags)
{
	return daxfs_d_revalidate_common(dir, name, dentry, flags);
}
#else
static int daxfs_d_revalidate(struct dentry *dentry, unsigned int flags)
{
	struct name_snapshot n;
	struct dentry *parent;
	int ret;

	if (flags & LOOKUP_RCU)
		return -ECHILD;

	parent = dget_parent(dentry);
	take_dentry_name_snapshot(&n, dentry);
	ret = daxfs_d_revalidate_common(d_inode(parent), &n.name, dentry,
					flags);
	release_dentry_name_snapshot(&n);
	dput(parent);
	return ret;
}
#endif

const struct dentry_operations daxfs_dentry_ops = {
	.d_revalidate	= daxfs_d_revalidate,
};
