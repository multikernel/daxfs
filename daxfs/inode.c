// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs inode operations
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/sched/signal.h>
#include "daxfs.h"

static struct kmem_cache *daxfs_inode_cachep;

struct inode *daxfs_alloc_inode(struct super_block *sb)
{
	struct daxfs_inode_info *di;

	di = alloc_inode_sb(sb, daxfs_inode_cachep, GFP_KERNEL);
	if (!di)
		return NULL;

	di->entry = NULL;
	di->map_count = 0;
	di->flock_count = 0;
	return &di->vfs_inode;
}

void daxfs_free_inode(struct inode *inode)
{
	kmem_cache_free(daxfs_inode_cachep, DAXFS_I(inode));
}

static void daxfs_inode_init_once(void *obj)
{
	struct daxfs_inode_info *di = obj;

	inode_init_once(&di->vfs_inode);
	mutex_init(&di->map_lock);
	xa_init(&di->map_pins);
	mutex_init(&di->flock_mutex);
}

static void refresh_perms(struct inode *inode)
{
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	umode_t mode = daxfs_load32(&entry->mode);
	kuid_t uid = make_kuid(&init_user_ns, daxfs_load32(&entry->uid));
	kgid_t gid = make_kgid(&init_user_ns, daxfs_load32(&entry->gid));

	if (inode->i_mode != mode)
		WRITE_ONCE(inode->i_mode, mode);
	if (!uid_eq(inode->i_uid, uid))
		inode->i_uid = uid;
	if (!gid_eq(inode->i_gid, gid))
		inode->i_gid = gid;
}

/* Take over what other kernels have changed */
void daxfs_refresh_inode(struct inode *inode)
{
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	loff_t size = daxfs_load64(&entry->size);
	u32 nlink = daxfs_load32(&entry->nlink);

	spin_lock(&inode->i_lock);
	refresh_perms(inode);
	if (i_size_read(inode) != size)
		i_size_write(inode, size);
	/* swapon refuses files without blocks, and du reports them as empty */
	inode->i_blocks = (size + 511) >> 9;
	inode_set_mtime_to_ts(inode, daxfs_decode_time(READ_ONCE(entry->mtime)));
	inode_set_ctime_to_ts(inode, daxfs_decode_time(READ_ONCE(entry->ctime)));
	if (inode->i_nlink != nlink)
		set_nlink(inode, nlink);
	spin_unlock(&inode->i_lock);
}

static void drop_user(struct daxfs_info *info, struct daxfs_inode_entry *entry)
{
	if (!daxfs_fenced(info))
		daxfs_change64(&entry->users, BIT_ULL(info->idx), 0);
}

/*
 * Get the inode that a directory entry points at, see DAXFS_CHILD_MAKE().
 * Returns -ESTALE if it has been deleted since @child was read.
 */
struct inode *daxfs_iget(struct super_block *sb, u64 child)
{
	struct daxfs_info *info = DAXFS_SB(sb);
	u32 gen = DAXFS_CHILD_GEN(child);
	struct daxfs_inode_entry *entry;
	struct inode *inode;
	int err = -EIO;

	/* The bit in users may belong to another mount by now */
	if (unlikely(daxfs_fenced(info)))
		return ERR_PTR(-EIO);

	inode = iget_locked(sb, DAXFS_CHILD_INO(child));
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode_state_read_once(inode) & I_NEW)) {
		if (inode->i_generation == gen)
			return inode;
		iput(inode);
		return ERR_PTR(-ESTALE);
	}

	entry = daxfs_tree_inode(info, inode->i_ino);
	if (!entry)
		goto fail;

	/* An inode is only used again if nobody has it once its names are gone */
	daxfs_change64(&entry->users, 0, BIT_ULL(info->idx));
	if (!daxfs_load32(&entry->nlink) || daxfs_load32(&entry->gen) != gen) {
		err = -ESTALE;
		goto fail_user;
	}

	DAXFS_I(inode)->entry = entry;
	inode->i_generation = gen;
	daxfs_refresh_inode(inode);
	/* Access times are not stored: reads must not write to shared memory */
	inode_set_atime_to_ts(inode, inode_get_mtime(inode));

	switch (inode->i_mode & S_IFMT) {
	case S_IFREG:
		inode->i_op = &daxfs_file_inode_ops;
		inode->i_fop = &daxfs_file_ops;
		break;
	case S_IFDIR:
		inode->i_op = &daxfs_dir_inode_ops;
		inode->i_fop = &daxfs_dir_ops;
		break;
	case S_IFLNK:
		inode->i_op = &daxfs_symlink_inode_ops;
		inode->i_link = (char *)daxfs_tree_get_link(info, entry);
		if (inode->i_link)
			break;
		fallthrough;
	default:
		pr_err_ratelimited("daxfs: bad inode %llu\n",
				   DAXFS_CHILD_INO(child));
		DAXFS_I(inode)->entry = NULL;
		inode->i_link = NULL;
		goto fail_user;
	}

	unlock_new_inode(inode);
	return inode;

fail_user:
	drop_user(info, entry);
fail:
	iget_failed(inode);
	return ERR_PTR(err);
}

void daxfs_evict_inode(struct inode *inode)
{
	struct daxfs_inode_info *di = DAXFS_I(inode);

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (di->entry)
		drop_user(DAXFS_SB(inode->i_sb), di->entry);
}

/* Do not keep a file in memory that another kernel has deleted */
int daxfs_drop_inode(struct inode *inode)
{
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;

	return !inode->i_nlink || inode_unhashed(inode) || !entry ||
	       !daxfs_load32(&entry->nlink);
}

/* Returns the next inode that @want accepts, and drops the last one, @prev */
static struct inode *next_inode(struct super_block *sb, struct inode *prev,
				bool (*want)(struct inode *inode))
{
	struct inode *inode, *found = NULL;

	spin_lock(&sb->s_inode_list_lock);
	inode = prev ? prev : list_entry(&sb->s_inodes, struct inode, i_sb_list);
	list_for_each_entry_continue(inode, &sb->s_inodes, i_sb_list) {
		if (!(inode_state_read_once(inode) & I_NEW) &&
		    DAXFS_I(inode)->entry && want(inode) && igrab(inode)) {
			found = inode;
			break;
		}
	}
	spin_unlock(&sb->s_inode_list_lock);
	iput(prev);
	cond_resched();
	return found;
}

static bool inode_unlinked(struct inode *inode)
{
	return !daxfs_load32(&DAXFS_I(inode)->entry->nlink);
}

/*
 * A name that another kernel has deleted stays in the dcache here until
 * someone looks it up, and its inode takes up space all that time.
 */
void daxfs_prune_unlinked(struct super_block *sb)
{
	struct inode *inode = NULL;

	while ((inode = next_inode(sb, inode, inode_unlinked)))
		d_prune_aliases(inode);
}

static bool inode_mapped(struct inode *inode)
{
	return READ_ONCE(DAXFS_I(inode)->map_count);
}

void daxfs_unmap_all(struct super_block *sb)
{
	struct inode *inode = NULL;

	while ((inode = next_inode(sb, inode, inode_mapped)))
		daxfs_unmap_inode(inode);
}

/* Set the ATTR_MTIME and ATTR_CTIME given in @flags to the current time */
void daxfs_touch(struct inode *inode, int flags)
{
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	struct timespec64 now = current_time(inode);

	if (flags & ATTR_MTIME)
		WRITE_ONCE(entry->mtime, daxfs_encode_time(now));
	if (flags & ATTR_CTIME)
		WRITE_ONCE(entry->ctime, daxfs_encode_time(now));
	daxfs_entry_changed(entry);
}

int daxfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		  struct kstat *stat, u32 request_mask,
		  unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);

	daxfs_refresh_inode(inode);
	generic_fillattr(idmap, request_mask, inode, stat);
	return 0;
}

int daxfs_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
{
	refresh_perms(inode);
	return generic_permission(idmap, inode, mask);
}

int __init daxfs_inode_cache_init(void)
{
	daxfs_inode_cachep = kmem_cache_create("daxfs_inode_cache",
					       sizeof(struct daxfs_inode_info),
					       0,
					       SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					       daxfs_inode_init_once);
	return daxfs_inode_cachep ? 0 : -ENOMEM;
}

void daxfs_inode_cache_destroy(void)
{
	/* Inodes are freed after a grace period */
	rcu_barrier();
	kmem_cache_destroy(daxfs_inode_cachep);
}
