// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs file operations
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/uio.h>
#include <linux/pagemap.h>
#include <linux/dma-buf.h>
#include <linux/splice.h>
#include <linux/prefetch.h>
#include "daxfs.h"

/*
 * Re-read i_size and times from the overlay inode (shared DAX memory) so
 * that cross-host writes to a file become visible immediately.
 * This is cheap: one pointer dereference into DAX memory.
 */
static void daxfs_refresh_inode(struct inode *inode, struct daxfs_info *info)
{
	struct daxfs_ovl_inode_entry *oie;

	if (!info->overlay)
		return;

	oie = daxfs_overlay_get_inode(info, inode->i_ino);
	if (oie) {
		loff_t ovl_size = le64_to_cpu(READ_ONCE(oie->size));

		if (ovl_size != inode->i_size) {
			i_size_write(inode, ovl_size);
			daxfs_update_blocks(inode);
		}
		inode_set_mtime_to_ts(inode,
			daxfs_decode_time(READ_ONCE(oie->mtime)));
		inode_set_ctime_to_ts(inode,
			daxfs_decode_time(READ_ONCE(oie->ctime)));
	}
}

/*
 * ============================================================================
 * Base image data access
 * ============================================================================
 */

/*
 * Get file data from base image, overlay, or pcache.
 *
 * Resolution order: overlay page → pcache → inline base image data
 *
 * COW granularity is per-page (block_size). After a partial-page write, only
 * the written page has an overlay entry; adjacent pages still resolve
 * through pcache or base image. This is intentional — each page is
 * independently versioned.
 *
 * If data comes from pcache, the slot is pinned (refcount incremented).
 * Caller MUST call daxfs_pcache_put_page(info, *pinned_slot) when done.
 * pinned_slot is set to -1 when data does not come from pcache.
 *
 * Returns NULL for a hole and ERR_PTR when the data exists but cannot be
 * read: a hole reads as zeros, a failure must not.
 */
/*
 * Look up an overlay page, checking the per-inode DRAM cache first.
 * On cache miss, falls back to the DAX hash table and caches the result.
 */
static void *daxfs_overlay_get_page_cached(struct daxfs_info *info,
					   struct inode *inode, u64 pgoff)
{
	struct daxfs_inode_info *di = DAXFS_I(inode);
	void *page;

	/* Fast path: check local DRAM cache */
	page = xa_load(&di->ovl_pages, pgoff);
	if (page)
		return page;

	/* Slow path: DAX hash lookup */
	page = daxfs_overlay_get_page(info, inode->i_ino, pgoff);
	if (page)
		xa_store(&di->ovl_pages, pgoff, page, GFP_ATOMIC);

	return page;
}

/* Once a truncate cuts into the base data, the base is never read again */
static bool daxfs_base_dropped(struct daxfs_info *info, struct inode *inode)
{
	struct daxfs_ovl_inode_entry *oie;

	oie = daxfs_overlay_get_inode(info, inode->i_ino);
	return oie && (le32_to_cpu(READ_ONCE(oie->flags)) &
		       DAXFS_OVL_INODE_NO_BASE);
}

void *daxfs_base_file_data(struct daxfs_info *info,
			   struct inode *inode,
			   loff_t pos, size_t len, size_t *out_len,
			   s32 *pinned_slot)
{
	struct daxfs_base_inode *raw;
	u64 ino = inode->i_ino;
	u64 data_offset, file_size;
	size_t avail;

	if (pinned_slot)
		*pinned_slot = -1;

	/* Check overlay first (with local DRAM cache) */
	if (info->overlay) {
		u64 pgoff = pos >> PAGE_SHIFT;
		void *page = daxfs_overlay_get_page_cached(info, inode,
							   pgoff);

		if (page) {
			u32 intra = pos & (PAGE_SIZE - 1);
			if (out_len)
				*out_len = min(len, (size_t)(PAGE_SIZE - intra));
			return page + intra;
		}
	}

	if (!info->base_inodes || ino < 1 || ino > info->base_inode_count)
		return NULL;

	raw = &info->base_inodes[ino - 1];
	data_offset = le64_to_cpu(raw->data_offset);
	file_size = le64_to_cpu(raw->size);

	if (pos >= file_size || daxfs_base_dropped(info, inode))
		return NULL;

	avail = file_size - pos;
	if (len > avail)
		len = avail;

	if (out_len)
		*out_len = len;

	/* External data mode: regular file data via pcache */
	if (info->pcache && S_ISREG(le32_to_cpu(raw->mode))) {
		u64 pcache_off = info->export_mode ? pos : (data_offset + pos);
		u64 pgoff = pcache_off >> PAGE_SHIFT;
		void *page;
		u32 intra;

		page = daxfs_pcache_get_page(info, ino, pgoff, pinned_slot);
		if (IS_ERR(page))
			return ERR_CAST(page);
		intra = pcache_off & (PAGE_SIZE - 1);
		if (out_len)
			*out_len = min(len, (size_t)(PAGE_SIZE - intra));
		return page + intra;
	}

	/*
	 * Bound the run against the mapped region, not just its start: the
	 * caller copies *out_len bytes from this pointer, and a truncated or
	 * malformed image can put data_offset+size past the end.
	 */
	{
		u64 off = le64_to_cpu(info->super->base_offset) +
			  data_offset + pos;

		if (off >= info->size)
			return ERR_PTR(-EIO);
		if (len > info->size - off)
			len = info->size - off;
		if (out_len)
			*out_len = len;
		return info->mem + off;
	}
}

/*
 * ============================================================================
 * Read operations
 * ============================================================================
 */

static ssize_t daxfs_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	loff_t pos = iocb->ki_pos;
	size_t count = iov_iter_count(to);
	size_t total = 0;
	void *ovl_prefetched = NULL;
	u64 ovl_prefetch_pgoff = 0;

	if (pos >= inode->i_size)
		return 0;

	if (pos + count > inode->i_size)
		count = inode->i_size - pos;

	while (count > 0) {
		size_t chunk;
		void *src;
		s32 pcslot = -1;

		/*
		 * Fast path: check per-inode overlay cache directly.
		 * Overlay pages are raw PAGE_SIZE allocations, so
		 * consecutively bump-allocated pages are contiguous.
		 *
		 * We prefetch the next page and remember the pointer
		 * across iterations to avoid redundant xa_load calls.
		 */
		if (info->overlay) {
			u64 pgoff = pos >> PAGE_SHIFT;
			void *page;

			if (ovl_prefetched &&
			    pgoff == ovl_prefetch_pgoff) {
				page = ovl_prefetched;
				ovl_prefetched = NULL;
			} else {
				page = xa_load(&di->ovl_pages, pgoff);
			}

			if (page) {
				u32 intra = pos & (PAGE_SIZE - 1);
				size_t contig = min(count,
						(size_t)(PAGE_SIZE - intra));

				/* Extend while next pages are contiguous */
				while (contig < count) {
					u64 next_pgoff = pgoff + 1 +
						(contig + intra -
						 PAGE_SIZE) / PAGE_SIZE;
					void *next =
					    daxfs_overlay_get_page_cached(
						info, inode, next_pgoff);
					if (next != page + contig + intra) {
						if (next) {
							ovl_prefetched = next;
							ovl_prefetch_pgoff =
								next_pgoff;
							prefetch(next);
						}
						break;
					}
					contig += min(count - contig,
						      (size_t)PAGE_SIZE);
				}

				if (daxfs_copy_to_iter(info, page + intra,
						       contig, to) != contig)
					return total ? total : -EFAULT;

				pos += contig;
				count -= contig;
				total += contig;
				continue;
			}
		}

		src = daxfs_base_file_data(info, inode, pos, count,
					   &chunk, &pcslot);
		if (IS_ERR(src))
			return total ? total : PTR_ERR(src);
		if (!src) {
			size_t zeroed;

			chunk = min(count, PAGE_SIZE - offset_in_page(pos));
			zeroed = iov_iter_zero(chunk, to);
			pos += zeroed;
			count -= zeroed;
			total += zeroed;
			if (zeroed != chunk) {
				if (!total)
					return -EFAULT;
				break;
			}
			continue;
		}

		if (daxfs_copy_to_iter(info, src, chunk, to) != chunk) {
			daxfs_pcache_put_page(info, pcslot);
			return total ? total : -EFAULT;
		}

		daxfs_pcache_put_page(info, pcslot);
		pos += chunk;
		count -= chunk;
		total += chunk;
	}

	iocb->ki_pos = pos;
	return total;
}

/*
 * ============================================================================
 * Write operations (overlay-backed)
 * ============================================================================
 */

/*
 * Mappings may hold a copy of [pos, pos + len): a page cache page, or, if
 * private, a page of their own while the data lives in the overlay.
 * Drop both, so that the next fault reads what was just written.
 */
static void daxfs_drop_copies(struct inode *inode, loff_t pos, size_t len)
{
	struct address_space *mapping = inode->i_mapping;
	pgoff_t first = pos >> PAGE_SHIFT;
	pgoff_t last = (pos + len - 1) >> PAGE_SHIFT;

	if (mapping_mapped(mapping))
		unmap_mapping_pages(mapping, first, last - first + 1, false);
	if (mapping->nrpages)
		invalidate_inode_pages2_range(mapping, first, last);
}

/*
 * Batch-preallocate overlay pages for a range of new (uncached) pages.
 * Scans the write range, identifies pages not yet in the xarray cache,
 * and allocates them in a single pool bump.  Pages are COW'd and cached.
 */
static void daxfs_write_prealloc(struct daxfs_info *info, struct inode *inode,
				 u64 first_pgoff, u64 last_pgoff)
{
	struct daxfs_inode_info *di = DAXFS_I(inode);
	u32 npages = last_pgoff - first_pgoff + 1;
	void **pages;
	u64 *pool_offs;
	u32 i, reserved;

	if (npages <= 1 || npages > 256)
		return;

	/* Only batch when ALL pages in the range are new */
	for (i = 0; i < npages; i++) {
		if (xa_load(&di->ovl_pages, first_pgoff + i))
			return; /* Some pages cached — let per-page path handle */
	}

	pages = kmalloc_array(npages, sizeof(void *), GFP_KERNEL);
	pool_offs = kmalloc_array(npages, sizeof(u64), GFP_KERNEL);
	if (!pages || !pool_offs) {
		kfree(pages);
		kfree(pool_offs);
		return;
	}

	/* Batch allocate entries from pool (no hash insert yet) */
	reserved = daxfs_overlay_alloc_pages_batch(info, inode->i_ino,
						   first_pgoff, npages,
						   pages, pool_offs);
	if (reserved == 0)
		goto out;

	/*
	 * Fill each page, publish to hash table, then cache.
	 * Skip base image lookup when inode has no base data.
	 */
	for (i = 0; i < npages; i++) {
		void *page = pages[i];
		u64 pgoff = first_pgoff + i;

		if (!page)
			continue;

		if (info->base_inodes && inode->i_ino >= 1 &&
		    inode->i_ino <= info->base_inode_count) {
			size_t base_len = 0;
			void *base_data;
			s32 pcslot = -1;

			base_data = daxfs_base_file_data(info, inode,
					(loff_t)pgoff << PAGE_SHIFT,
					PAGE_SIZE, &base_len, &pcslot);
			/* Leave it to the per-page path to report the error */
			if (IS_ERR(base_data))
				continue;
			if (base_data && base_len > 0)
				memcpy(page, base_data,
				       min(base_len, (size_t)PAGE_SIZE));
			if (base_len < PAGE_SIZE)
				memset(page + base_len, 0,
				       PAGE_SIZE - base_len);
			daxfs_pcache_put_page(info, pcslot);
		} else {
			memset(page, 0, PAGE_SIZE);
		}

		/* Publish AFTER page is fully initialised */
		page = daxfs_overlay_publish_page(info, inode->i_ino,
						  pgoff, pool_offs[i], page);
		if (page)
			xa_store(&di->ovl_pages, pgoff, page, GFP_KERNEL);
	}

out:
	kfree(pool_offs);
	kfree(pages);
}

static ssize_t daxfs_do_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_ovl_inode_entry *oie;
	loff_t pos;
	size_t len;
	size_t total = 0;
	ssize_t ret;
	ssize_t err = 0;

	if (!info->overlay)
		return -EROFS;

	/*
	 * Enforces s_maxbytes, RLIMIT_FSIZE and O_LARGEFILE. It also performs
	 * the O_APPEND repositioning that the VFS leaves to ->write_iter,
	 * without which an append-mode fd writes at its stale ki_pos (0 on a
	 * freshly opened fd), corrupting the file.
	 */
	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		return ret;

	oie = daxfs_copy_up_inode(inode);
	if (IS_ERR(oie))
		return PTR_ERR(oie);

	len = ret;
	pos = iocb->ki_pos;

	/* Batch-preallocate overlay pages for multi-page writes */
	{
		u64 first_pgoff = pos >> PAGE_SHIFT;
		u64 last_pgoff = (pos + len - 1) >> PAGE_SHIFT;

		if (last_pgoff > first_pgoff)
			daxfs_write_prealloc(info, inode,
					     first_pgoff, last_pgoff);
	}

	while (len > 0) {
		u64 pgoff = pos >> PAGE_SHIFT;
		u32 intra = pos & (PAGE_SIZE - 1);
		size_t chunk = min(len, (size_t)(PAGE_SIZE - intra));
		size_t copied = 0;
		void *page;

		page = daxfs_overlay_get_page_cached(info, inode, pgoff);
		if (!page) {
			void *new_page;
			u64 pool_off;

			/* Allocate new overlay page (pool only, not published) */
			page = daxfs_overlay_alloc_page(info, inode->i_ino,
							pgoff, &pool_off);
			if (!page) {
				err = -ENOSPC;
				break;
			}

			/*
			 * Fill new overlay page before publishing.
			 * Full-page writes need no base data copy, unless
			 * the user data turns out to be incomplete.
			 */
			if (chunk == PAGE_SIZE) {
				copied = daxfs_copy_from_iter(info, page,
							      chunk, from);
				if (copied != chunk) {
					iov_iter_revert(from, copied);
					copied = 0;
				}
			}
			if (!copied) {
				size_t base_len = 0;
				void *base_data;
				s32 pcslot = -1;

				base_data = daxfs_base_file_data(info,
					inode,
					(loff_t)pgoff << PAGE_SHIFT,
					PAGE_SIZE, &base_len, &pcslot);
				if (IS_ERR(base_data)) {
					err = PTR_ERR(base_data);
					break;
				}
				if (base_data && base_len > 0)
					memcpy(page, base_data,
					       min(base_len, (size_t)PAGE_SIZE));
				daxfs_pcache_put_page(info, pcslot);

				if (base_len < PAGE_SIZE)
					memset(page + base_len, 0,
					       PAGE_SIZE - base_len);
			}

			/* Publish to hash table AFTER COW is complete */
			new_page = page;
			page = daxfs_overlay_publish_page(info, inode->i_ino,
							  pgoff, pool_off,
							  new_page);
			if (page != new_page) {
				/* No space, or another host was faster */
				iov_iter_revert(from, copied);
				copied = 0;
			}
			if (!page) {
				err = -ENOSPC;
				break;
			}

			xa_store(&DAXFS_I(inode)->ovl_pages, pgoff, page,
				 GFP_KERNEL);
		}

		if (!copied)
			copied = daxfs_copy_from_iter(info, page + intra,
						      chunk, from);
		daxfs_drop_copies(inode, pos, chunk);
		if (copied != chunk) {
			pos += copied;
			total += copied;
			err = -EFAULT;
			break;
		}

		pos += chunk;
		len -= chunk;
		total += chunk;
	}

	if (!total)
		return err;

	/* Update inode size if extending */
	if (pos > inode->i_size) {
		inode->i_size = pos;
		daxfs_update_blocks(inode);
		/*
		 * Atomic field update: only touch size, not other
		 * fields. Avoids lost-update race where a concurrent
		 * setattr (mode/uid/gid change) gets overwritten.
		 */
		WRITE_ONCE(oie->size, cpu_to_le64(pos));
		smp_wmb();
	}

	iocb->ki_pos = pos;
	daxfs_touch(inode, ATTR_MTIME | ATTR_CTIME);
	return total;
}

static ssize_t daxfs_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret;

	if (iocb->ki_flags & IOCB_NOWAIT) {
		if (!inode_trylock(inode))
			return -EAGAIN;
	} else {
		inode_lock(inode);
	}
	ret = daxfs_do_write(iocb, from);
	inode_unlock(inode);
	return ret;
}

static void daxfs_copy_page(void *dst, const void *src, size_t len)
{
	if (src && len > 0) {
		memcpy(dst, src, min(len, (size_t)PAGE_SIZE));
		if (len < PAGE_SIZE)
			memset(dst + len, 0, PAGE_SIZE - len);
	} else {
		memset(dst, 0, PAGE_SIZE);
	}
}

/* Give page @pgoff its own overlay page, copied from the base */
static void *daxfs_overlay_cow_page(struct daxfs_info *info,
				    struct inode *inode, u64 pgoff)
{
	void *data, *base;
	size_t base_len;
	u64 pool_off;
	s32 pcslot;

	data = daxfs_overlay_get_page_cached(info, inode, pgoff);
	if (data)
		return data;

	data = daxfs_overlay_alloc_page(info, inode->i_ino, pgoff, &pool_off);
	if (!data)
		return ERR_PTR(-ENOSPC);

	base = daxfs_base_file_data(info, inode, (loff_t)pgoff << PAGE_SHIFT,
				    PAGE_SIZE, &base_len, &pcslot);
	if (IS_ERR(base))
		return base;
	daxfs_copy_page(data, base, base_len);
	daxfs_pcache_put_page(info, pcslot);

	data = daxfs_overlay_publish_page(info, inode->i_ino, pgoff, pool_off,
					  data);
	if (!data)
		return ERR_PTR(-ENOSPC);
	xa_store(&DAXFS_I(inode)->ovl_pages, pgoff, data, GFP_KERNEL);
	return data;
}

/*
 * Before a truncate to @size drops the base data, copy the base pages
 * below @size into the overlay. Returns 1 if the base must be dropped.
 */
static int daxfs_copy_up_base(struct daxfs_info *info, struct inode *inode,
			      loff_t size)
{
	u64 pgoff;

	if (!info->base_inodes || !daxfs_valid_base_ino(info, inode->i_ino) ||
	    daxfs_base_dropped(info, inode) ||
	    size >= le64_to_cpu(info->base_inodes[inode->i_ino - 1].size))
		return 0;

	for (pgoff = 0; pgoff < DIV_ROUND_UP(size, PAGE_SIZE); pgoff++) {
		void *page = daxfs_overlay_cow_page(info, inode, pgoff);

		if (IS_ERR(page))
			return PTR_ERR(page);
		cond_resched();
	}
	return 1;
}

/* Overlay pages cannot leave the hash, so zero them from @from to @to */
static void daxfs_zero_overlay(struct daxfs_info *info, struct inode *inode,
			       loff_t from, loff_t to)
{
	u64 end = min_t(u64, DIV_ROUND_UP(to, PAGE_SIZE), DAXFS_MAX_PGOFF + 1);
	u64 pgoff = from >> PAGE_SHIFT;
	u32 intra = offset_in_page(from);
	void *page;

	if (intra) {
		page = daxfs_overlay_get_page_cached(info, inode, pgoff);
		if (page)
			memset(page + intra, 0, PAGE_SIZE - intra);
		pgoff++;
	}

	daxfs_overlay_zero_pages(info, inode->i_ino, pgoff, end);
}

int daxfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		  struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_ovl_inode_entry *oie;
	loff_t old_size = i_size_read(inode);
	int drop_base = 0;
	int ret;

	if (!info->overlay)
		return -EROFS;

	ret = setattr_prepare(idmap, dentry, attr);
	if (ret)
		return ret;

	if (attr->ia_valid & ATTR_SIZE) {
		drop_base = daxfs_copy_up_base(info, inode, attr->ia_size);
		if (drop_base < 0)
			return drop_base;

		/* truncate() leaves the times to the filesystem */
		if (attr->ia_size != old_size &&
		    !(attr->ia_valid & (ATTR_MTIME | ATTR_CTIME))) {
			attr->ia_mtime = attr->ia_ctime = current_time(inode);
			attr->ia_valid |= ATTR_MTIME | ATTR_CTIME;
		}
	}

	/*
	 * Update individual fields of the overlay inode in-place.
	 * Each WRITE_ONCE is atomic for its field width, so concurrent
	 * setattr calls touching different fields won't clobber each other.
	 */
	oie = daxfs_copy_up_inode(inode);
	if (IS_ERR(oie))
		return PTR_ERR(oie);

	/* Another host may have extended the file past our i_size */
	old_size = max_t(loff_t, old_size, le64_to_cpu(READ_ONCE(oie->size)));
	if (drop_base)
		WRITE_ONCE(oie->flags, cpu_to_le32(
			le32_to_cpu(READ_ONCE(oie->flags)) |
			DAXFS_OVL_INODE_NO_BASE));
	if (attr->ia_valid & ATTR_SIZE)
		WRITE_ONCE(oie->size, cpu_to_le64(attr->ia_size));
	if (attr->ia_valid & ATTR_MODE)
		WRITE_ONCE(oie->mode, cpu_to_le32(attr->ia_mode));
	if (attr->ia_valid & ATTR_UID)
		WRITE_ONCE(oie->uid, cpu_to_le32(
			from_kuid(&init_user_ns, attr->ia_uid)));
	if (attr->ia_valid & ATTR_GID)
		WRITE_ONCE(oie->gid, cpu_to_le32(
			from_kgid(&init_user_ns, attr->ia_gid)));
	if (attr->ia_valid & ATTR_MTIME)
		WRITE_ONCE(oie->mtime, daxfs_encode_time(attr->ia_mtime));
	if (attr->ia_valid & ATTR_CTIME)
		WRITE_ONCE(oie->ctime, daxfs_encode_time(attr->ia_ctime));
	smp_wmb();

	/*
	 * setattr_copy() does not handle ATTR_SIZE — the filesystem
	 * must update i_size itself.  Use truncate_setsize() which
	 * also invalidates any stale pagecache above the new size.
	 */
	if (attr->ia_valid & ATTR_SIZE) {
		truncate_setsize(inode, attr->ia_size);
		daxfs_update_blocks(inode);
		if (attr->ia_size < old_size)
			daxfs_zero_overlay(info, inode, attr->ia_size, old_size);
	}

	setattr_copy(idmap, inode, attr);
	return 0;
}

/*
 * ============================================================================
 * DAX mmap fault handling
 * ============================================================================
 */

static unsigned long daxfs_data_to_pfn(struct daxfs_info *info, void *data)
{
	phys_addr_t phys;

	if (!data)
		return 0;
	phys = daxfs_mem_phys(info, daxfs_mem_offset(info, data));
	return phys ? (phys >> PAGE_SHIFT) : 0;
}

/*
 * Map a copy of data the page cache must not hold. Nothing could migrate
 * the copy, so it must not be movable: hot-remove of ZONE_MOVABLE expects
 * every page there to move.
 */
static vm_fault_t daxfs_fault_copy(struct vm_fault *vmf,
				   struct daxfs_info *info, void *data,
				   size_t len, s32 pcslot)
{
	struct page *page = alloc_page(GFP_HIGHUSER);
	void *dst;

	if (!page) {
		daxfs_pcache_put_page(info, pcslot);
		return VM_FAULT_OOM;
	}

	dst = kmap_local_page(page);
	daxfs_copy_page(dst, data, len);
	kunmap_local(dst);

	daxfs_pcache_put_page(info, pcslot);

	__SetPageUptodate(page);
	lock_page(page);
	vmf->page = page;
	return VM_FAULT_LOCKED;
}

/* Give the page at @pos its own overlay page, copied from the base */
static void *daxfs_fault_overlay_page(struct daxfs_info *info,
				      struct inode *inode, loff_t pos)
{
	void *data;

	sb_start_pagefault(inode->i_sb);
	data = daxfs_overlay_cow_page(info, inode, pos >> PAGE_SHIFT);
	sb_end_pagefault(inode->i_sb);
	return IS_ERR(data) ? NULL : data;
}

/*
 * Map an overlay page. Mappings that read the page before it was in the
 * overlay hold it in the page cache, and must not miss what is written now.
 */
static vm_fault_t daxfs_map_overlay_page(struct vm_fault *vmf, void *data,
					 pgprot_t prot)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	unsigned long pfn;

	if (!IS_ALIGNED((unsigned long)data, PAGE_SIZE))
		return VM_FAULT_SIGBUS;
	pfn = daxfs_data_to_pfn(info, data);
	if (!pfn)
		return VM_FAULT_SIGBUS;

	/* Pairs with daxfs_map_cached_page() */
	smp_mb();
	if (inode->i_mapping->nrpages)
		invalidate_inode_pages2_range(inode->i_mapping, vmf->pgoff,
					      vmf->pgoff);

	return vmf_insert_pfn_prot(vmf->vma, vmf->address, pfn, prot);
}

/*
 * Map a page that is not in the overlay from the page cache. Returns 0 if
 * the page has moved to the overlay in the meantime.
 */
static vm_fault_t daxfs_map_cached_page(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	vm_fault_t ret;

	/* Another kernel may have truncated the file */
	if (!READ_ONCE(di->cache_no_base) && daxfs_base_dropped(info, inode)) {
		invalidate_inode_pages2(inode->i_mapping);
		WRITE_ONCE(di->cache_no_base, true);
	}

	ret = filemap_fault(vmf);
	if (!(ret & VM_FAULT_LOCKED))
		return ret;

	/*
	 * Either this sees a new overlay page, or whoever maps it finds the
	 * page in the cache, and waits for its lock until it is mapped.
	 */
	smp_mb();
	if (!daxfs_overlay_get_page_cached(info, inode, vmf->pgoff))
		return ret;

	unlock_page(vmf->page);
	put_page(vmf->page);
	vmf->page = NULL;
	return 0;
}

static vm_fault_t daxfs_dax_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct inode *inode = file_inode(vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	loff_t pos = (loff_t)vmf->pgoff << PAGE_SHIFT;
	vm_fault_t ret;
	void *data;

	if (vmf->flags & FAULT_FLAG_WRITE) {
		if (!info->overlay)
			return VM_FAULT_SIGBUS;
		data = daxfs_fault_overlay_page(info, inode, pos);
		if (!data)
			return VM_FAULT_SIGBUS;
		return daxfs_map_overlay_page(vmf, data,
					vm_get_page_prot(vma->vm_flags));
	}

	if (pos >= i_size_read(inode))
		return VM_FAULT_SIGBUS;

	/* Base data in the region can be mapped if it never changes */
	if (!info->overlay && !info->pcache) {
		size_t len;

		data = daxfs_base_file_data(info, inode, pos, PAGE_SIZE, &len,
					    NULL);
		if (IS_ERR(data))
			return VM_FAULT_SIGBUS;
		if (data && IS_ALIGNED((unsigned long)data, PAGE_SIZE)) {
			unsigned long pfn = daxfs_data_to_pfn(info, data);

			if (pfn)
				return vmf_insert_pfn_prot(vma, vmf->address,
							   pfn,
							   vma->vm_page_prot);
		}
	}

	data = daxfs_overlay_get_page_cached(info, inode, vmf->pgoff);
	if (!data) {
		ret = daxfs_map_cached_page(vmf);
		if (ret)
			return ret;
		data = daxfs_overlay_get_page_cached(info, inode, vmf->pgoff);
	}
	return daxfs_map_overlay_page(vmf, data, vma->vm_page_prot);
}

/*
 * Also serves as page_mkwrite: without it, the first write to a copy that
 * a read fault mapped would reuse the copy and never reach the file.
 */
static vm_fault_t daxfs_dax_mkwrite(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct inode *inode = file_inode(vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	loff_t pos = (loff_t)vmf->pgoff << PAGE_SHIFT;
	void *data;

	if (!(vma->vm_flags & VM_SHARED))
		return VM_FAULT_SIGBUS;

	if (!info->overlay)
		return VM_FAULT_SIGBUS;

	data = daxfs_fault_overlay_page(info, inode, pos);
	if (!data)
		return VM_FAULT_SIGBUS;

	zap_special_vma_range(vma, vmf->address, PAGE_SIZE);

	return daxfs_map_overlay_page(vmf, data,
				      vm_get_page_prot(vma->vm_flags));
}

static const struct vm_operations_struct daxfs_dax_vm_ops = {
	.fault		= daxfs_dax_fault,
	.page_mkwrite	= daxfs_dax_mkwrite,
	.pfn_mkwrite	= daxfs_dax_mkwrite,
};

/* Base image data never changes, so the page cache may keep a copy */
static bool daxfs_page_immutable(struct daxfs_info *info,
				 struct inode *inode, pgoff_t pgoff)
{
	if (info->pcache || !daxfs_valid_base_ino(info, inode->i_ino))
		return false;
	return !info->overlay ||
	       (!daxfs_overlay_get_page_cached(info, inode, pgoff) &&
		!daxfs_base_dropped(info, inode));
}

/*
 * Private mappings share page cache pages, which reclaim and migration
 * can move. Data that may change, in this kernel or another, is copied
 * at fault time instead, as the page cache would serve it stale.
 */
static vm_fault_t daxfs_private_fault(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	loff_t pos = (loff_t)vmf->pgoff << PAGE_SHIFT;
	size_t len = 0;
	s32 pcslot;
	void *data;

	if (daxfs_page_immutable(info, inode, vmf->pgoff))
		return filemap_fault(vmf);

	if (pos >= i_size_read(inode))
		return VM_FAULT_SIGBUS;

	data = daxfs_base_file_data(info, inode, pos, PAGE_SIZE, &len, &pcslot);
	if (IS_ERR(data))
		return VM_FAULT_SIGBUS;
	return daxfs_fault_copy(vmf, info, data, len, pcslot);
}

/* No ->map_pages: fault-around would map cached pages without the check */
static const struct vm_operations_struct daxfs_private_vm_ops = {
	.fault		= daxfs_private_fault,
};

/*
 * ============================================================================
 * File operations
 * ============================================================================
 */

static int daxfs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);

	if ((vma->vm_flags & VM_WRITE) && !info->overlay)
		return -EACCES;

	file_accessed(file);

	if (vma->vm_flags & VM_SHARED) {
		vm_flags_set(vma, VM_PFNMAP);
		vma->vm_ops = &daxfs_dax_vm_ops;
	} else {
		vma->vm_ops = &daxfs_private_vm_ops;
	}
	return 0;
}

/*
 * ioctl handler - allows userspace tools to get the dma-buf fd.
 */
long daxfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct daxfs_info *info = DAXFS_SB(file_inode(file)->i_sb);

	switch (cmd) {
	case DAXFS_IOC_GET_DMABUF: {
		int fd;

		if (!info->dmabuf)
			return -ENOENT;	/* Not a dma-buf mount */

		get_dma_buf(info->dmabuf);
		fd = dma_buf_fd(info->dmabuf, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			dma_buf_put(info->dmabuf);
		return fd;
	}
	}
	return -ENOTTY;
}

/* Only mappings use the page cache, for data that is not in the overlay */
static int daxfs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	loff_t pos = folio_pos(folio);
	loff_t end = min_t(loff_t, pos + PAGE_SIZE, i_size_read(inode));
	void *dst = kmap_local_folio(folio, 0);
	size_t done = 0;
	int err = 0;

	while (pos + done < end) {
		size_t len = 0;
		s32 pcslot;
		void *src = daxfs_base_file_data(info, inode, pos + done,
						 end - pos - done, &len, &pcslot);

		if (IS_ERR(src)) {
			err = PTR_ERR(src);
			break;
		}
		if (src && len)
			memcpy(dst + done, src, len);
		daxfs_pcache_put_page(info, pcslot);
		if (!src || !len)
			break;
		done += len;
	}
	memset(dst + done, 0, PAGE_SIZE - done);
	kunmap_local(dst);

	if (!err)
		folio_mark_uptodate(folio);
	folio_unlock(folio);
	return err;
}

const struct address_space_operations daxfs_aops = {
	.read_folio	= daxfs_read_folio,
	.migrate_folio	= filemap_migrate_folio,
};

int daxfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct daxfs_info *info = DAXFS_SB(file_inode(file)->i_sb);

	if (info->overlay) {
		u64 ovl_offset = le64_to_cpu(info->super->overlay_offset);
		u64 ovl_size = le64_to_cpu(info->super->overlay_size);

		daxfs_mem_sync(info, daxfs_mem_ptr(info, ovl_offset, ovl_size),
			       ovl_size);
	}
	return 0;
}

static int daxfs_file_open(struct inode *inode, struct file *file)
{
	daxfs_refresh_inode(inode, DAXFS_SB(inode->i_sb));
	return 0;
}

const struct file_operations daxfs_file_ops = {
	.open		= daxfs_file_open,
	.llseek		= generic_file_llseek,
	.read_iter	= daxfs_read_iter,
	.write_iter	= daxfs_write_iter,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
	.mmap		= daxfs_file_mmap,
	.fsync		= daxfs_fsync,
	.unlocked_ioctl	= daxfs_ioctl,
};

int daxfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		  struct kstat *stat, u32 request_mask,
		  unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);

	daxfs_refresh_inode(inode, DAXFS_SB(inode->i_sb));
	generic_fillattr(idmap, request_mask, inode, stat);
	return 0;
}

const struct inode_operations daxfs_file_inode_ops = {
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
};

const struct inode_operations daxfs_symlink_inode_ops = {
	.get_link	= simple_get_link,
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
};
