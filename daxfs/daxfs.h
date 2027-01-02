/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */
#ifndef _FS_DAXFS_H
#define _FS_DAXFS_H

#include <linux/fs.h>
#include <linux/version.h>
#include <linux/types.h>
#include <linux/dma-buf.h>
#include <linux/iosys-map.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include "daxfs_format.h"
#include "coherence.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0)
#define zap_special_vma_range zap_vma_ptes
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
static inline unsigned int inode_state_read_once(struct inode *inode)
{
	return READ_ONCE(inode->i_state);
}
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
static inline void set_default_d_op(struct super_block *sb,
				    const struct dentry_operations *ops)
{
	sb->s_d_op = ops;
}
#endif

struct daxfs_host;

struct daxfs_info {
	struct super_block *sb;

	void *mem;
	phys_addr_t phys_addr;
	size_t size;
	struct dma_buf *dmabuf;
	struct iosys_map dma_map;

	struct daxfs_super *super;
	struct daxfs_bucket *buckets;
	u32 bucket_mask;
	struct daxfs_inode_entry *inodes;
	u32 max_inodes;
	struct daxfs_dirent_entry *names;
	u32 max_names;
	char *links;
	u64 link_size;
	struct daxfs_set *sets;
	u32 set_count;
	__le32 *pins;
	__le64 *fill;
	void *data;

	u32 participant_count;
	u64 id;				/* This mount as a participant */
	u32 idx;
	bool stopping;			/* This kernel shuts down */

	struct daxfs_host *host;	/* Set while this mount does the disk I/O */
	wait_queue_head_t fill_wait;
	wait_queue_head_t flush_wait;

	struct delayed_work housekeeping;
	u64 unlink_seen;
	struct {
		u64 id;
		u64 beat;
		unsigned long since;
		bool warned;
	} peers[DAXFS_MAX_PARTICIPANTS];
};

struct daxfs_inode_info {
	struct inode vfs_inode;		/* Must be first */
	struct daxfs_inode_entry *entry;

	struct mutex map_lock;
	unsigned int map_count;		/* Mappings of the file */
	struct xarray map_pins;		/* Pages they may have mapped */

	struct mutex flock_mutex;
	unsigned int flock_count;	/* Open files that hold a flock */
};

static inline struct daxfs_info *DAXFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

static inline struct daxfs_inode_info *DAXFS_I(struct inode *inode)
{
	return container_of(inode, struct daxfs_inode_info, vfs_inode);
}

static inline __le64 daxfs_encode_time(struct timespec64 ts)
{
	return cpu_to_le64(timespec64_to_ns(&ts));
}

static inline struct timespec64 daxfs_decode_time(__le64 time)
{
	return ns_to_timespec64(le64_to_cpu(time));
}

/* dax_mem.c: the mapped region */
int daxfs_mem_init_dmabuf(struct daxfs_info *info, struct file *dmabuf_file);
int daxfs_mem_init_phys(struct daxfs_info *info, phys_addr_t phys_addr,
			size_t size);
void daxfs_mem_exit(struct daxfs_info *info);
void *daxfs_mem_ptr(struct daxfs_info *info, u64 offset, size_t len);
phys_addr_t daxfs_mem_phys(struct daxfs_info *info, u64 offset);
size_t daxfs_copy_to_iter(struct daxfs_info *info, void *src, size_t len,
			  struct iov_iter *to);
size_t daxfs_copy_from_iter(struct daxfs_info *info, void *dst, size_t len,
			    struct iov_iter *from);

/* validate.c */
int daxfs_validate_super(struct daxfs_info *info);

/*
 * tree.c: inodes and names. A name can be used for something else once it is
 * deleted, so hold the lock of its directory while using it, or check with
 * daxfs_names_reused() afterwards. The flush thread need not, as it is the one
 * that makes them available, and nor does who got it from a locked inode.
 */
struct daxfs_inode_entry *daxfs_tree_inode(struct daxfs_info *info, u64 ino);
struct daxfs_dirent_entry *daxfs_tree_name(struct daxfs_info *info, u64 nr);
struct daxfs_dirent_entry *daxfs_tree_lookup(struct daxfs_info *info, u64 dir,
					     const char *name, u32 len,
					     u64 *child);
struct daxfs_dirent_entry *daxfs_tree_get_name(struct daxfs_info *info,
					       struct daxfs_inode_entry *dir,
					       const struct qstr *name);
struct daxfs_inode_entry *daxfs_tree_alloc_inode(struct daxfs_info *info);
void daxfs_tree_free_inode(struct daxfs_info *info,
			   struct daxfs_inode_entry *entry);
void daxfs_tree_reclaim_names(struct daxfs_info *info);
int daxfs_tree_set_link(struct daxfs_info *info,
			struct daxfs_inode_entry *entry, const char *target,
			size_t len);
const char *daxfs_tree_get_link(struct daxfs_info *info,
				struct daxfs_inode_entry *entry);
struct daxfs_inode_entry *daxfs_tree_next_inode(struct daxfs_info *info,
						u64 *ino);
struct daxfs_dirent_entry *daxfs_tree_next_name(struct daxfs_info *info,
						u64 *nr);
bool daxfs_tree_dir_empty(struct daxfs_info *info,
			  struct daxfs_inode_entry *dir);
int daxfs_tree_iterate(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		       struct dir_context *ctx);

static inline u64 daxfs_name_nr(struct daxfs_info *info,
				const struct daxfs_dirent_entry *de)
{
	return de - info->names + 1;
}

/* Call before looking at names without a lock */
static inline u64 daxfs_names_begin(struct daxfs_info *info)
{
	return daxfs_observe64(&info->super->name_epoch);
}

/* Can what was read since daxfs_names_begin() belong to another name? */
static inline bool daxfs_names_reused(struct daxfs_info *info, u64 epoch)
{
	/* Pairs with the cmpxchg that raises it, before names are used again */
	smp_rmb();
	return daxfs_load64(&info->super->name_epoch) != epoch;
}

/* Is this, which can be DAXFS_HOST_*, the number of a name? */
static inline bool daxfs_host_is_name(u64 where)
{
	return where != DAXFS_HOST_NONE && where != DAXFS_HOST_STAGED;
}

static inline u64 daxfs_entry_child(const struct daxfs_inode_entry *entry)
{
	return DAXFS_CHILD_MAKE(le32_to_cpu(entry->mode),
				daxfs_load32(&entry->gen),
				le64_to_cpu(entry->ino));
}

/* Have the next flush look at @entry */
static inline void daxfs_entry_changed(struct daxfs_inode_entry *entry)
{
	daxfs_add64(&entry->change, 1);
}

static inline bool daxfs_entry_has_flag(const struct daxfs_inode_entry *entry,
					u32 flag)
{
	return daxfs_load32(&entry->flags) & flag;
}

/* participant.c: locks, and cleaning up after dead participants */
int daxfs_join(struct daxfs_info *info, bool recover);
void daxfs_leave(struct daxfs_info *info);
void daxfs_shutdown(struct daxfs_info *info);
bool daxfs_fenced(struct daxfs_info *info);
int daxfs_lock(struct daxfs_info *info, __le64 *lock);
void daxfs_unlock(struct daxfs_info *info, __le64 *lock);
int daxfs_lock_inodes(struct daxfs_info *info,
		      struct daxfs_inode_entry **entries, int count);
void daxfs_unlock_inodes(struct daxfs_info *info,
			 struct daxfs_inode_entry **entries, int count);
int daxfs_declare_dead(struct daxfs_info *info, u64 id);
bool daxfs_storage_alive(struct daxfs_info *info);

/* cache.c: the shared page cache. Slots are returned pinned. */
#define DAXFS_GET_WRITE		(1 << 0)	/* Take a write pin */
#define DAXFS_GET_NOWAIT	(1 << 1)	/* -EAGAIN if there is no free slot */

s64 daxfs_cache_get(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		    u64 pgoff, unsigned int flags);
void daxfs_cache_put(struct daxfs_info *info, u64 slot, bool write);
void daxfs_cache_dirty(struct daxfs_info *info, u64 slot);
void daxfs_cache_zero(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      u64 from, u64 to);
bool daxfs_cache_drop(struct daxfs_info *info, u64 slot, u64 tag);
void daxfs_cache_recover(struct daxfs_info *info, u64 id);
struct daxfs_slot *daxfs_cache_slot(struct daxfs_info *info, u64 slot);
bool daxfs_cache_has_writers(struct daxfs_info *info, u64 slot);
bool daxfs_cache_busy(struct daxfs_info *info);

static inline u64 daxfs_slot_count(struct daxfs_info *info)
{
	return (u64)info->set_count * DAXFS_SET_SLOTS;
}

static inline void *daxfs_cache_data(struct daxfs_info *info, u64 slot)
{
	return info->data + (slot << PAGE_SHIFT);
}

/* host.c: disk I/O, by the one mount that has the storage lease */
int daxfs_host_start(struct daxfs_info *info, const char *path);
void daxfs_host_stop(struct daxfs_info *info);
int daxfs_sync(struct daxfs_info *info);

bool daxfs_reclaim(struct daxfs_info *info, const __le64 *stack);

/* inode.c */
struct inode *daxfs_iget(struct super_block *sb, u64 child);
void daxfs_refresh_inode(struct inode *inode);
void daxfs_touch(struct inode *inode, int flags);
int daxfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		  struct kstat *stat, u32 request_mask,
		  unsigned int query_flags);
int daxfs_permission(struct mnt_idmap *idmap, struct inode *inode, int mask);
struct inode *daxfs_alloc_inode(struct super_block *sb);
void daxfs_free_inode(struct inode *inode);
void daxfs_evict_inode(struct inode *inode);
int daxfs_drop_inode(struct inode *inode);
void daxfs_prune_unlinked(struct super_block *sb);
void daxfs_unmap_all(struct super_block *sb);
int __init daxfs_inode_cache_init(void);
void daxfs_inode_cache_destroy(void);

/* file.c */
extern const struct inode_operations daxfs_file_inode_ops;
extern const struct inode_operations daxfs_symlink_inode_ops;
extern const struct file_operations daxfs_file_ops;
long daxfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
int daxfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		  struct iattr *attr);
int daxfs_fsync(struct file *file, loff_t start, loff_t end, int datasync);
bool daxfs_unmap_slot(struct daxfs_info *info, u64 slot);
void daxfs_drop_map_pins(struct inode *inode);
void daxfs_unmap_inode(struct inode *inode);

/* dir.c */
extern const struct inode_operations daxfs_dir_inode_ops;
extern const struct file_operations daxfs_dir_ops;
extern const struct dentry_operations daxfs_dentry_ops;

#endif /* _FS_DAXFS_H */
