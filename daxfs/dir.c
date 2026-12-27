// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs directory operations
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include "daxfs.h"

/*
 * Get directory entries from base image (flat dirent array)
 */
static struct daxfs_dirent *daxfs_get_base_dirents(struct daxfs_info *info,
						   u64 dir_ino, u32 *count)
{
	struct daxfs_base_inode *dir_raw;
	u64 base_offset;
	u64 data_offset;
	u64 size;

	if (!info->base_inodes || dir_ino > info->base_inode_count) {
		*count = 0;
		return NULL;
	}

	dir_raw = &info->base_inodes[dir_ino - 1];
	data_offset = le64_to_cpu(dir_raw->data_offset);
	size = le64_to_cpu(dir_raw->size);

	if (size == 0) {
		*count = 0;
		return NULL;
	}

	/* data_offset is relative to base image start */
	base_offset = le64_to_cpu(info->super->base_offset);

	/* Validate dirent array fits in mapped region */
	if (!daxfs_valid_offset(info, base_offset + data_offset, size)) {
		*count = 0;
		return NULL;
	}

	*count = size / DAXFS_DIRENT_SIZE;
	return daxfs_mem_ptr(info, base_offset + data_offset);
}

/*
 * Check if name exists in base image only (no overlay checks)
 */
bool daxfs_name_exists_base(struct daxfs_info *info, u64 parent_ino,
			    const char *name, int namelen, u64 *ino_out)
{
	struct daxfs_dirent *dirents;
	u32 dirent_count, i;

	dirents = daxfs_get_base_dirents(info, parent_ino, &dirent_count);
	for (i = 0; i < dirent_count; i++) {
		struct daxfs_dirent *de = &dirents[i];
		u16 child_name_len = le16_to_cpu(de->name_len);

		if (namelen == child_name_len &&
		    memcmp(name, de->name, namelen) == 0) {
			if (ino_out)
				*ino_out = le32_to_cpu(de->ino);
			return true;
		}
	}

	return false;
}

/*
 * Unified lookup: overlay first, then base image.
 * If the overlay has a tombstone for this name, it's deleted.
 */
static struct dentry *daxfs_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct inode *inode = NULL;
	u64 ino;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	/* Check overlay first */
	if (info->overlay) {
		struct daxfs_ovl_dirent_entry *de;

		de = daxfs_overlay_lookup_dirent(info, dir->i_ino,
						 dentry->d_name.name,
						 dentry->d_name.len);
		if (de) {
			if (le32_to_cpu(de->flags) & DAXFS_OVL_DIRENT_TOMBSTONE)
				return d_splice_alias(NULL, dentry);
			ino = le64_to_cpu(de->child_ino);
			inode = daxfs_iget(dir->i_sb, ino);
			if (IS_ERR(inode))
				return ERR_CAST(inode);
			return d_splice_alias(inode, dentry);
		}
	}

	/*
	 * Check base image. No need to re-check overlay for tombstones here:
	 * if overlay had a tombstone for this name, we would have found it
	 * in the overlay check above and returned NULL already.
	 */
	if (daxfs_name_exists_base(info, dir->i_ino,
				   dentry->d_name.name, dentry->d_name.len,
				   &ino)) {
		inode = daxfs_iget(dir->i_sb, ino);
		if (IS_ERR(inode))
			return ERR_CAST(inode);
	}

	return d_splice_alias(inode, dentry);
}

static int daxfs_create(struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *dentry, umode_t mode, bool excl)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_ovl_inode_entry ie;
	struct inode *inode;
	u64 new_ino;
	int ret;

	if (!info->overlay)
		return -EROFS;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;

	/* Allocate inode number */
	new_ino = daxfs_overlay_alloc_ino(info);
	if (!new_ino)
		return -ENOSPC;

	/* Create overlay inode entry */
	ie.type = cpu_to_le32(DAXFS_OVL_INODE);
	ie.mode = cpu_to_le32(mode);
	ie.uid = cpu_to_le32(from_kuid(&init_user_ns, current_fsuid()));
	ie.gid = cpu_to_le32(from_kgid(&init_user_ns, current_fsgid()));
	ie.size = cpu_to_le64(0);
	ie.nlink = cpu_to_le32(1);
	ie.flags = 0;
	ie.mtime = daxfs_encode_time(current_time(dir));
	ie.ctime = ie.mtime;

	ret = daxfs_overlay_insert_inode(info, new_ino, &ie);
	if (ret)
		return ret;

	/* Create dirent in overlay */
	ret = daxfs_overlay_create_dirent(info, dir->i_ino, new_ino, mode,
					  dentry->d_name.name,
					  dentry->d_name.len);
	if (ret)
		return ret;

	/* Create VFS inode */
	inode = daxfs_iget(dir->i_sb, new_ino);
	if (IS_ERR(inode))
		return PTR_ERR(inode);

	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);

	d_instantiate(dentry, inode);
	return 0;
}

static int __daxfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, umode_t mode)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_ovl_inode_entry ie;
	struct inode *inode;
	u64 new_ino;
	int ret;

	if (!info->overlay)
		return -EROFS;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;

	new_ino = daxfs_overlay_alloc_ino(info);
	if (!new_ino)
		return -ENOSPC;

	ie.type = cpu_to_le32(DAXFS_OVL_INODE);
	ie.mode = cpu_to_le32(mode | S_IFDIR);
	ie.uid = cpu_to_le32(from_kuid(&init_user_ns, current_fsuid()));
	ie.gid = cpu_to_le32(from_kgid(&init_user_ns, current_fsgid()));
	ie.size = cpu_to_le64(0);
	ie.nlink = cpu_to_le32(2);	/* . and parent link */
	ie.flags = 0;
	ie.mtime = daxfs_encode_time(current_time(dir));
	ie.ctime = ie.mtime;

	ret = daxfs_overlay_insert_inode(info, new_ino, &ie);
	if (ret)
		return ret;

	ret = daxfs_overlay_create_dirent(info, dir->i_ino, new_ino,
					  mode | S_IFDIR,
					  dentry->d_name.name,
					  dentry->d_name.len);
	if (ret)
		return ret;

	inode = daxfs_iget(dir->i_sb, new_ino);
	if (IS_ERR(inode))
		return PTR_ERR(inode);

	inc_nlink(dir);
	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);

	d_instantiate(dentry, inode);
	return 0;
}

/*
 * ->mkdir changed from returning int to returning struct dentry * in
 * Linux 6.15 (a dentry may be substituted for the one passed in, NULL
 * meaning "keep the original"). Wrap the shared helper accordingly.
 * ERR_PTR(0) is NULL, so the success path maps cleanly.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
static struct dentry *daxfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				  struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(__daxfs_mkdir(idmap, dir, dentry, mode));
}
#else
static int daxfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *dentry, umode_t mode)
{
	return __daxfs_mkdir(idmap, dir, dentry, mode);
}
#endif

/* Account for a name of @inode that is gone */
static void daxfs_drop_link(struct inode *inode)
{
	struct daxfs_ovl_inode_entry *oie;

	drop_nlink(inode);

	/*
	 * Persist the decremented link count so a hard-linked inode reports
	 * the right nlink after remount. Only meaningful when an overlay
	 * inode entry exists (it always does for a still-referenced inode
	 * that was created or hard-linked in the overlay).
	 */
	oie = daxfs_overlay_get_inode(DAXFS_SB(inode->i_sb), inode->i_ino);
	if (oie) {
		WRITE_ONCE(oie->nlink, cpu_to_le32(inode->i_nlink));
		smp_wmb();
	}

	/* Do not spend an overlay entry on a base inode that is going away */
	if (inode->i_nlink)
		daxfs_touch(inode, ATTR_CTIME);
	else
		inode_set_ctime_current(inode);
}

static int daxfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	int ret;

	if (!info->overlay)
		return -EROFS;

	ret = daxfs_overlay_delete_dirent(info, dir->i_ino,
					  dentry->d_name.name,
					  dentry->d_name.len);
	if (ret)
		return ret;

	daxfs_drop_link(d_inode(dentry));
	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);

	return 0;
}

/*
 * Check if a directory is empty (no live children in base image or overlay).
 * Base image entries that have overlay tombstones are considered deleted.
 */
static bool daxfs_dir_is_empty(struct daxfs_info *info, struct inode *dir)
{
	struct daxfs_dirent *dirents;
	u32 dirent_count, i;

	/* Check base image entries (skip tombstoned ones) */
	dirents = daxfs_get_base_dirents(info, dir->i_ino, &dirent_count);
	for (i = 0; i < dirent_count; i++) {
		struct daxfs_dirent *de = &dirents[i];
		u16 name_len = le16_to_cpu(de->name_len);

		if (info->overlay) {
			struct daxfs_ovl_dirent_entry *ode;

			ode = daxfs_overlay_lookup_dirent(info, dir->i_ino,
							  de->name, name_len);
			if (ode && (le32_to_cpu(ode->flags) &
				    DAXFS_OVL_DIRENT_TOMBSTONE))
				continue;
		}
		return false;
	}

	/* Check overlay entries */
	if (daxfs_overlay_dir_has_entries(info, dir->i_ino))
		return false;

	return true;
}

static int daxfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct inode *inode = d_inode(dentry);

	if (!daxfs_dir_is_empty(info, inode))
		return -ENOTEMPTY;

	return daxfs_unlink(dir, dentry);
}

static int daxfs_symlink(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, const char *target)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_ovl_inode_entry ie;
	struct inode *inode;
	u64 new_ino;
	size_t target_len = strlen(target);
	int ret;

	if (!info->overlay)
		return -EROFS;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;

	new_ino = daxfs_overlay_alloc_ino(info);
	if (!new_ino)
		return -ENOSPC;

	ie.type = cpu_to_le32(DAXFS_OVL_INODE);
	ie.mode = cpu_to_le32(S_IFLNK | 0777);
	ie.uid = cpu_to_le32(from_kuid(&init_user_ns, current_fsuid()));
	ie.gid = cpu_to_le32(from_kgid(&init_user_ns, current_fsgid()));
	ie.size = cpu_to_le64(target_len);
	ie.nlink = cpu_to_le32(1);
	ie.flags = 0;
	ie.mtime = daxfs_encode_time(current_time(dir));
	ie.ctime = ie.mtime;

	ret = daxfs_overlay_insert_inode(info, new_ino, &ie);
	if (ret)
		return ret;

	/* Store symlink target in first data page */
	{
		u64 pool_off;
		void *page = daxfs_overlay_alloc_page(info, new_ino, 0,
						      &pool_off);

		if (!page)
			return -ENOSPC;
		memcpy(page, target, target_len + 1);
		page = daxfs_overlay_publish_page(info, new_ino, 0,
						  pool_off, page);
		if (!page)
			return -ENOSPC;
	}

	ret = daxfs_overlay_create_dirent(info, dir->i_ino, new_ino,
					  S_IFLNK | 0777,
					  dentry->d_name.name,
					  dentry->d_name.len);
	if (ret)
		return ret;

	inode = daxfs_iget(dir->i_sb, new_ino);
	if (IS_ERR(inode))
		return PTR_ERR(inode);

	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);

	d_instantiate(dentry, inode);
	return 0;
}

/*
 * Hard link: add a second name in @dir for the inode behind @old_dentry.
 *
 * The new dirent points at the existing inode number, so lookup of either
 * name resolves to the same overlay inode entry. The link count is bumped
 * both on the VFS inode and in the persisted overlay entry; if the target
 * still lives only in the read-only base image, an overlay entry is
 * materialized from current VFS state first (same copy-up as ->setattr).
 */
static int daxfs_link(struct dentry *old_dentry, struct inode *dir,
		      struct dentry *dentry)
{
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct inode *inode = d_inode(old_dentry);
	struct daxfs_ovl_inode_entry *existing;
	u32 new_nlink;
	int ret;

	if (!info->overlay)
		return -EROFS;

	if (dentry->d_name.len > DAXFS_NAME_MAX)
		return -ENAMETOOLONG;

	/* VFS rejects directory hard links before calling us; guard anyway. */
	if (S_ISDIR(inode->i_mode))
		return -EPERM;

	new_nlink = inode->i_nlink + 1;

	/* Persist the bumped link count in the overlay inode entry. */
	existing = daxfs_copy_up_inode(inode);
	if (IS_ERR(existing))
		return PTR_ERR(existing);
	WRITE_ONCE(existing->nlink, cpu_to_le32(new_nlink));
	smp_wmb();

	/* New name -> same inode number. */
	ret = daxfs_overlay_create_dirent(info, dir->i_ino, inode->i_ino,
					  inode->i_mode,
					  dentry->d_name.name,
					  dentry->d_name.len);
	if (ret) {
		/* Roll back the link-count bump on failure. */
		WRITE_ONCE(existing->nlink, cpu_to_le32(new_nlink - 1));
		smp_wmb();
		return ret;
	}

	inc_nlink(inode);
	daxfs_touch(inode, ATTR_CTIME);
	daxfs_touch(dir, ATTR_MTIME | ATTR_CTIME);

	ihold(inode);
	d_instantiate(dentry, inode);
	return 0;
}

/*
 * Rename: point the new name at the inode FIRST, then delete the old name.
 *
 * Ordering matters for crash safety: if we crash between the two
 * overlay operations, the file is visible in both locations (harmless
 * duplication) rather than invisible in both (data loss).
 *
 * A new name that exists switches from one inode to the other in a single
 * store, so at no time is it missing. Programs commit a file by renaming it
 * over the last version, and rely on this.
 */
static int daxfs_rename(struct mnt_idmap *idmap, struct inode *old_dir,
			struct dentry *old_dentry, struct inode *new_dir,
			struct dentry *new_dentry, unsigned int flags)
{
	struct daxfs_info *info = DAXFS_SB(old_dir->i_sb);
	struct inode *inode = d_inode(old_dentry);
	struct inode *target = d_inode(new_dentry);
	int ret;

	if (!info->overlay)
		return -EROFS;

	if (flags & ~RENAME_NOREPLACE)
		return -EINVAL;

	if (target && (flags & RENAME_NOREPLACE))
		return -EEXIST;

	/* The VFS made sure that only a directory replaces a directory */
	if (target && S_ISDIR(target->i_mode) &&
	    !daxfs_dir_is_empty(info, target))
		return -ENOTEMPTY;

	/* Step 1: Set new dirent (file becomes visible in new location) */
	ret = daxfs_overlay_create_dirent(info, new_dir->i_ino, inode->i_ino,
					  inode->i_mode,
					  new_dentry->d_name.name,
					  new_dentry->d_name.len);
	if (ret)
		return ret;

	/* Step 2: Remove old dirent (file disappears from old location) */
	ret = daxfs_overlay_delete_dirent(info, old_dir->i_ino,
					  old_dentry->d_name.name,
					  old_dentry->d_name.len);
	if (ret) {
		/* Undo step 1. Its dirent exists, so this needs no space. */
		if (target)
			daxfs_overlay_create_dirent(info, new_dir->i_ino,
						    target->i_ino,
						    target->i_mode,
						    new_dentry->d_name.name,
						    new_dentry->d_name.len);
		else
			daxfs_overlay_delete_dirent(info, new_dir->i_ino,
						    new_dentry->d_name.name,
						    new_dentry->d_name.len);
		return ret;
	}

	if (target)
		daxfs_drop_link(target);
	daxfs_touch(inode, ATTR_CTIME);
	daxfs_touch(old_dir, ATTR_MTIME | ATTR_CTIME);
	if (new_dir != old_dir)
		daxfs_touch(new_dir, ATTR_MTIME | ATTR_CTIME);

	return 0;
}

/*
 * A position must keep its meaning while names come and go, so it does not
 * count the names listed so far:
 *
 *   0, 1               . and ..
 *   2 + i              entry i of the base image, deleted or not
 *   2 + base count     start of the overlay entries, see
 *                      daxfs_overlay_iterate_dir()
 */
static int daxfs_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct daxfs_info *info = DAXFS_SB(dir->i_sb);
	struct daxfs_dirent *dirents;
	u32 dirent_count;

	if (!dir_emit_dots(file, ctx))
		return 0;

	/*
	 * Emit the names from the base image, as what the overlay turned them
	 * into. daxfs_overlay_iterate_dir() leaves them out.
	 */
	dirents = daxfs_get_base_dirents(info, dir->i_ino, &dirent_count);
	for (; ctx->pos - 2 < dirent_count; ctx->pos++) {
		struct daxfs_dirent *de = &dirents[ctx->pos - 2];
		u64 child_ino = le32_to_cpu(de->ino);
		u16 name_len = le16_to_cpu(de->name_len);
		u32 mode = le32_to_cpu(de->mode);
		unsigned char dtype;

		if (info->overlay) {
			struct daxfs_ovl_dirent_entry *ode;

			ode = daxfs_overlay_lookup_dirent(info, dir->i_ino,
							  de->name, name_len);
			if (ode) {
				if (le32_to_cpu(ode->flags) &
				    DAXFS_OVL_DIRENT_TOMBSTONE)
					continue;
				child_ino = le64_to_cpu(ode->child_ino);
				mode = le32_to_cpu(ode->child_mode);
			}
		}

		switch (mode & S_IFMT) {
		case S_IFREG: dtype = DT_REG; break;
		case S_IFDIR: dtype = DT_DIR; break;
		case S_IFLNK: dtype = DT_LNK; break;
		default: dtype = DT_UNKNOWN; break;
		}

		if (!dir_emit(ctx, de->name, name_len, child_ino, dtype))
			return 0;
	}

	/* Emit entries from overlay */
	if (info->overlay)
		return daxfs_overlay_iterate_dir(info, dir->i_ino, ctx,
						 2 + (loff_t)dirent_count);

	return 0;
}

const struct inode_operations daxfs_dir_inode_ops = {
	.lookup		= daxfs_lookup,
	.create		= daxfs_create,
	.mkdir		= daxfs_mkdir,
	.link		= daxfs_link,
	.unlink		= daxfs_unlink,
	.rmdir		= daxfs_rmdir,
	.rename		= daxfs_rename,
	.symlink	= daxfs_symlink,
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
};

const struct file_operations daxfs_dir_ops = {
	.iterate_shared	= daxfs_iterate,
	.read		= generic_read_dir,
	.llseek		= generic_file_llseek,
	.fsync		= daxfs_fsync,
	.unlocked_ioctl	= daxfs_ioctl,
};
