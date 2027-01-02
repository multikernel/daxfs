// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs superblock operations
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/io.h>
#include <linux/reboot.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/seq_file.h>
#include "daxfs.h"
#include "daxfs_version.h"

enum daxfs_param {
	Opt_phys,
	Opt_size,
	Opt_dmabuf,
	Opt_export,
	Opt_recover,
};

static const struct fs_parameter_spec daxfs_fs_parameters[] = {
	fsparam_u64("phys", Opt_phys),
	fsparam_u64("size", Opt_size),
	fsparam_fd("dmabuf", Opt_dmabuf),
	fsparam_string("export", Opt_export),
	fsparam_flag("recover", Opt_recover),
	{}
};

struct daxfs_fs_context {
	phys_addr_t phys_addr;
	size_t size;
	struct file *dmabuf_file;	/* dma-buf file from FSCONFIG_SET_FD */
	char *export_path;		/* Do the disk I/O, for this directory */
	bool recover;			/* Every participant there was is gone */
};

static int daxfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct daxfs_fs_context *ctx = fc->fs_private;
	struct fs_parse_result result;
	int opt;

	opt = fs_parse(fc, daxfs_fs_parameters, param, &result);
	if (opt < 0)
		return opt;

	switch (opt) {
	case Opt_phys:
		ctx->phys_addr = result.uint_64;
		break;
	case Opt_size:
		ctx->size = result.uint_64;
		break;
	case Opt_dmabuf:
		if (ctx->dmabuf_file)
			fput(ctx->dmabuf_file);
		ctx->dmabuf_file = get_file(param->file);
		break;
	case Opt_export:
		kfree(ctx->export_path);
		ctx->export_path = kstrdup(param->string, GFP_KERNEL);
		if (!ctx->export_path)
			return -ENOMEM;
		break;
	case Opt_recover:
		ctx->recover = true;
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

static int daxfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct daxfs_info *info = DAXFS_SB(dentry->d_sb);
	struct daxfs_super *super = info->super;
	u64 max = le32_to_cpu(super->max_inodes);

	/* Files end up on the host, so it is what limits them */
	buf->f_type = DAXFS_SUPER_MAGIC;
	buf->f_bsize = PAGE_SIZE;
	buf->f_blocks = daxfs_load64(&super->host_blocks);
	buf->f_bfree = daxfs_load64(&super->host_bfree);
	buf->f_bavail = daxfs_load64(&super->host_bavail);
	buf->f_files = max;
	buf->f_ffree = max - min(daxfs_load64(&super->next_ino) - 1, max);
	buf->f_namelen = DAXFS_NAME_MAX;
	return 0;
}

static int daxfs_sync_fs(struct super_block *sb, int wait)
{
	return wait ? daxfs_sync(DAXFS_SB(sb)) : 0;
}

static int daxfs_show_options(struct seq_file *m, struct dentry *root)
{
	struct daxfs_info *info = DAXFS_SB(root->d_sb);

	if (info->dmabuf)
		seq_puts(m, ",source=dmabuf");
	/* A dma-buf scattered over memory has no address to show */
	if (info->phys_addr)
		seq_printf(m, ",phys=0x%llx", (unsigned long long)info->phys_addr);
	seq_printf(m, ",size=%zu", info->size);
	return 0;
}

static const struct super_operations daxfs_super_ops = {
	.alloc_inode	= daxfs_alloc_inode,
	.free_inode	= daxfs_free_inode,
	.evict_inode	= daxfs_evict_inode,
	.drop_inode	= daxfs_drop_inode,
	.sync_fs	= daxfs_sync_fs,
	.statfs		= daxfs_statfs,
	.show_options	= daxfs_show_options,
};

/* On failure, daxfs_kill_sb() cleans up */
static int daxfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct daxfs_fs_context *ctx = fc->fs_private;
	struct daxfs_inode_entry *root_entry;
	struct daxfs_info *info;
	struct inode *root_inode;
	int ret;

	info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return -ENOMEM;
	ret = init_srcu_struct(&info->srcu);
	if (ret) {
		kfree(info);
		return ret;
	}
	sb->s_fs_info = info;
	info->sb = sb;
	init_waitqueue_head(&info->fill_wait);
	init_waitqueue_head(&info->flush_wait);

	if (ctx->dmabuf_file) {
		ret = daxfs_mem_init_dmabuf(info, ctx->dmabuf_file);
	} else if (ctx->phys_addr && ctx->size) {
		ret = daxfs_mem_init_phys(info, ctx->phys_addr, ctx->size);
	} else {
		pr_err("daxfs: need dmabuf fd or phys/size options\n");
		ret = -EINVAL;
	}
	if (ret)
		return ret;

	info->super = daxfs_mem_ptr(info, 0, sizeof(*info->super));
	if (!info->super) {
		pr_err("daxfs: region of %zu bytes is too small\n", info->size);
		return -EINVAL;
	}
	ret = daxfs_validate_super(info);
	if (ret)
		return ret;

	sb->s_op = &daxfs_super_ops;
	sb->s_magic = DAXFS_SUPER_MAGIC;
	set_default_d_op(sb, &daxfs_dentry_ops);
	/* stat() reports it as st_blksize, which programs use as buffer size */
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	/* Page cache tags hold a limited page offset */
	sb->s_maxbytes = min_t(u64, MAX_LFS_FILESIZE,
			       (DAXFS_MAX_PGOFF + 1) << PAGE_SHIFT);
	sb->s_time_gran = 1;
	/* Times are stored as signed 64-bit nanoseconds */
	sb->s_time_min = div_s64(S64_MIN, NSEC_PER_SEC) + 1;
	sb->s_time_max = div_s64(S64_MAX, NSEC_PER_SEC) - 1;

	ret = daxfs_join(info, ctx->recover);
	if (ret)
		return ret;
	if (ctx->export_path) {
		ret = daxfs_host_start(info, ctx->export_path);
		if (ret)
			return ret;
	}

	root_entry = daxfs_tree_inode(info, DAXFS_ROOT_INO);
	if (!root_entry || !S_ISDIR(daxfs_load32(&root_entry->mode))) {
		pr_err("daxfs: the region has no root directory\n");
		return -EINVAL;
	}
	root_inode = daxfs_iget(sb, daxfs_entry_child(root_entry));
	if (IS_ERR(root_inode))
		return PTR_ERR(root_inode);
	sb->s_root = d_make_root(root_inode);
	if (!sb->s_root)
		return -ENOMEM;

	pr_info("daxfs: mounted as participant %u (id 0x%llx)%s\n",
		info->idx, info->id, info->host ? ", does the disk I/O" : "");
	return 0;
}

static int daxfs_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, daxfs_fill_super);
}

static void daxfs_free_fc(struct fs_context *fc)
{
	struct daxfs_fs_context *ctx = fc->fs_private;

	if (ctx) {
		if (ctx->dmabuf_file)
			fput(ctx->dmabuf_file);
		kfree(ctx->export_path);
		kfree(ctx);
	}
}

/*
 * A remount with the export option takes over the disk I/O, if the participant
 * that did it is gone. The other options may be repeated and change nothing.
 */
static int daxfs_reconfigure(struct fs_context *fc)
{
	struct daxfs_fs_context *ctx = fc->fs_private;
	struct daxfs_info *info = DAXFS_SB(fc->root->d_sb);

	if (!ctx->export_path || info->host)
		return 0;
	return daxfs_host_start(info, ctx->export_path);
}

static const struct fs_context_operations daxfs_context_ops = {
	.parse_param	= daxfs_parse_param,
	.get_tree	= daxfs_get_tree,
	.reconfigure	= daxfs_reconfigure,
	.free		= daxfs_free_fc,
};

static int daxfs_init_fs_context(struct fs_context *fc)
{
	struct daxfs_fs_context *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	fc->fs_private = ctx;
	fc->ops = &daxfs_context_ops;
	return 0;
}

static void daxfs_kill_sb(struct super_block *sb)
{
	struct daxfs_info *info = DAXFS_SB(sb);

	/* It may hold inodes for a moment, which must all be gone below */
	if (info && info->id)
		cancel_delayed_work_sync(&info->housekeeping);

	kill_anon_super(sb);
	if (!info)
		return;

	/* The last flush deletes files that were only kept open here */
	daxfs_host_stop(info);
	if (info->id)
		daxfs_leave(info);
	/* A path walk in RCU mode may still be in d_revalidate() */
	synchronize_rcu();
	synchronize_srcu(&info->srcu);
	cleanup_srcu_struct(&info->srcu);
	daxfs_mem_exit(info);
	kfree(info);
}

static struct file_system_type daxfs_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "daxfs",
	.init_fs_context	= daxfs_init_fs_context,
	.parameters		= daxfs_fs_parameters,
	.kill_sb		= daxfs_kill_sb,
	.fs_flags		= FS_RENAME_DOES_D_MOVE,
};

static void shutdown_sb(struct super_block *sb, void *unused)
{
	if (!DAXFS_SB(sb)->host)
		daxfs_shutdown(DAXFS_SB(sb));
}

static void sync_host_sb(struct super_block *sb, void *unused)
{
	if (DAXFS_SB(sb)->host)
		daxfs_sync(DAXFS_SB(sb));
}

/*
 * The one that does the disk I/O stays, as nobody could take over from it. It
 * comes last, to write back what the other mounts here leave behind.
 */
static int daxfs_reboot(struct notifier_block *nb, unsigned long action,
			void *data)
{
	iterate_supers_type(&daxfs_fs_type, shutdown_sb, NULL);
	iterate_supers_type(&daxfs_fs_type, sync_host_sb, NULL);
	return NOTIFY_DONE;
}

static struct notifier_block daxfs_reboot_nb = {
	.notifier_call = daxfs_reboot,
};

static int __init daxfs_init(void)
{
	int err;

	err = daxfs_inode_cache_init();
	if (err)
		return err;

	err = register_filesystem(&daxfs_fs_type);
	if (err)
		goto fail_cache;

	err = register_reboot_notifier(&daxfs_reboot_nb);
	if (err)
		goto fail_filesystem;

	return 0;

fail_filesystem:
	unregister_filesystem(&daxfs_fs_type);
fail_cache:
	daxfs_inode_cache_destroy();
	return err;
}

static void __exit daxfs_exit(void)
{
	unregister_reboot_notifier(&daxfs_reboot_nb);
	unregister_filesystem(&daxfs_fs_type);
	daxfs_inode_cache_destroy();
}

module_init(daxfs_init);
module_exit(daxfs_exit);
MODULE_LICENSE("GPL");
MODULE_ALIAS_FS("daxfs");
MODULE_AUTHOR("Cong Wang <cwang@multikernel.io>");
MODULE_DESCRIPTION("DAX-based filesystem for shared memory");
MODULE_VERSION(DAXFS_RELEASE_STRING);
/*
 * MODULE_IMPORT_NS took a bare token until Linux 6.13, where it switched
 * to a string literal (the macro stopped stringifying its argument).
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS(DMA_BUF);
#else
MODULE_IMPORT_NS("DMA_BUF");
#endif
