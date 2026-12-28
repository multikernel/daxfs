// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs DAX memory storage layer
 *
 * This module provides the storage abstraction for DAXFS, handling
 * memory mapping (memremap/dma-buf) and pointer access.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/io.h>
#include <linux/slab.h>
#include <linux/dma-buf.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/uio.h>
#include "daxfs.h"

/*
 * A dma-buf that is one run of physical memory has an address the region
 * can be found at again, by this kernel or by one that replaces it. The
 * exporter does not say whether it is, so every page is asked.
 */
static phys_addr_t daxfs_dmabuf_phys(struct daxfs_info *info)
{
	phys_addr_t first = daxfs_mem_phys(info, 0);
	u64 off;

	if (!first || !PAGE_ALIGNED(info->mem))
		return 0;
	for (off = PAGE_SIZE; off < info->size; off += PAGE_SIZE) {
		if (daxfs_mem_phys(info, off) != first + off)
			return 0;
		if (!(off & (SZ_64M - 1)))
			cond_resched();
	}
	return first;
}

/**
 * daxfs_mem_init_dmabuf - Initialize storage from dma-buf
 * @info: filesystem info structure to initialize
 * @dmabuf_file: file reference to dma-buf
 *
 * Returns 0 on success, negative error code on failure.
 */
int daxfs_mem_init_dmabuf(struct daxfs_info *info, struct file *dmabuf_file)
{
	struct dma_buf *dmabuf;
	int ret;

	dmabuf = dmabuf_file->private_data;
	if (!dmabuf || dmabuf->file != dmabuf_file) {
		pr_err("daxfs: not a dma-buf fd\n");
		return -EINVAL;
	}

	get_dma_buf(dmabuf);
	ret = dma_buf_vmap(dmabuf, &info->dma_map);
	if (ret) {
		dma_buf_put(dmabuf);
		return ret;
	}

	info->dmabuf = dmabuf;
	info->mem = info->dma_map.vaddr;
	info->size = dmabuf->size;
	info->phys_addr = daxfs_dmabuf_phys(info);

	/*
	 * dma-buf / dma_heap memory is cache-coherent within this host, so the
	 * default COHERENT backend is correct. A CXL device source will select
	 * DAXFS_MEM_CXL3 here in phase 2; an explicit mem_model= override (set
	 * before mapping) is left untouched, so do not assign here.
	 */
	pr_info("daxfs: coherence backend = %s\n",
		info->mem_model == DAXFS_MEM_CXL3 ? "cxl3" : "coherent");

	return 0;
}

/**
 * daxfs_mem_init_phys - Initialize storage from physical address
 * @info: filesystem info structure to initialize
 * @phys_addr: physical address of the DAX region
 * @size: size of the DAX region in bytes
 *
 * Returns 0 on success, negative error code on failure.
 */
int daxfs_mem_init_phys(struct daxfs_info *info, phys_addr_t phys_addr,
			size_t size)
{
	info->phys_addr = phys_addr;
	info->size = size;

	info->mem = memremap(phys_addr, size, MEMREMAP_WB);
	if (!info->mem) {
		pr_err("daxfs: failed to map %pa size %zu\n",
		       &phys_addr, size);
		return -ENOMEM;
	}

	/* WB-mapped physical memory is coherent within this host (see dmabuf). */
	pr_info("daxfs: coherence backend = %s\n",
		info->mem_model == DAXFS_MEM_CXL3 ? "cxl3" : "coherent");

	return 0;
}

/**
 * daxfs_mem_exit - Release storage mapping
 * @info: filesystem info structure
 */
void daxfs_mem_exit(struct daxfs_info *info)
{
	if (info->dmabuf) {
		dma_buf_vunmap(info->dmabuf, &info->dma_map);
		dma_buf_put(info->dmabuf);
		info->dmabuf = NULL;
	} else if (info->mem) {
		memunmap(info->mem);
	}
	info->mem = NULL;
}

/**
 * daxfs_mem_ptr - Convert offset to pointer
 * @info: filesystem info structure
 * @offset: byte offset from start of DAX region
 * @len: number of bytes the caller accesses through the pointer
 *
 * Returns pointer to the specified offset, or NULL if any of the @len bytes
 * is out of bounds.
 */
void *daxfs_mem_ptr(struct daxfs_info *info, u64 offset, size_t len)
{
	if (!daxfs_valid_offset(info, offset, len))
		return NULL;
	return info->mem + offset;
}

/* Is [ptr, ptr+len) entirely inside the mapped DAX region? */
static bool daxfs_in_region(struct daxfs_info *info, void *ptr, size_t len)
{
	size_t off;

	if (!info->mem || ptr < info->mem)
		return false;

	off = (char *)ptr - (char *)info->mem;
	if (off > info->size)
		return false;

	return len <= info->size - off;
}

/*
 * Copy between the DAX region and userspace.
 *
 * copy_to_iter() runs hardened usercopy's check_heap_object() on the source,
 * and for a vmalloc address that means find_vmap_area(): a vmap node spinlock
 * per call, plus a walk backwards across nodes because one vmap_area spans
 * the whole region while addr_to_node_id() changes every vmap_zone_size
 * bytes. Every backend lands there except memremap() over system RAM
 * (dma_buf_vmap() vmaps, and memremap() falls back to ioremap() for memory
 * the kernel does not own, which is the multikernel spawn case).
 *
 * Bypass the check as drivers/dax/super.c does, after bounds-checking the
 * range ourselves. The userspace side is already validated by access_ok()
 * in the vfs read/write path.
 */
size_t daxfs_copy_to_iter(struct daxfs_info *info, void *src, size_t len,
			  struct iov_iter *to)
{
	if (WARN_ON_ONCE(!daxfs_in_region(info, src, len)))
		return 0;

	return _copy_to_iter(src, len, to);
}

size_t daxfs_copy_from_iter(struct daxfs_info *info, void *dst, size_t len,
			    struct iov_iter *from)
{
	if (WARN_ON_ONCE(!daxfs_in_region(info, dst, len)))
		return 0;

	return _copy_from_iter(dst, len, from);
}

/**
 * daxfs_mem_offset - Convert pointer to offset
 * @info: filesystem info structure
 * @ptr: pointer within DAX region
 *
 * Returns byte offset, or -1 if pointer is outside the region.
 */
u64 daxfs_mem_offset(struct daxfs_info *info, void *ptr)
{
	if (ptr < info->mem || ptr >= info->mem + info->size)
		return (u64)-1;
	return ptr - info->mem;
}

/**
 * daxfs_mem_phys - Get physical address for offset
 * @info: filesystem info structure
 * @offset: byte offset from start of DAX region
 *
 * Returns physical address, or 0 on failure.
 */
phys_addr_t daxfs_mem_phys(struct daxfs_info *info, u64 offset)
{
	void *ptr;
	struct page *page;

	if (offset >= info->size)
		return 0;

	/* Fast path for physical address mounts */
	if (info->phys_addr)
		return info->phys_addr + offset;

	/* For dma-buf mounts, derive physical address from virtual */
	ptr = info->mem + offset;

	if (is_vmalloc_addr(ptr)) {
		page = vmalloc_to_page(ptr);
		if (!page)
			return 0;
		return page_to_phys(page) + offset_in_page(ptr);
	}

	/* Direct-mapped memory */
	return virt_to_phys(ptr);
}

/**
 * daxfs_mem_sync - Ensure writes are visible
 * @info: filesystem info structure
 * @ptr: pointer to start of region to sync
 * @size: size of region to sync in bytes
 */
void daxfs_mem_sync(struct daxfs_info *info, void *ptr, size_t size)
{
	(void)info;

	if (!ptr || !size)
		return;

	/*
	 * Ensure all prior stores are globally visible. On platforms
	 * with ADR/eADR, this is sufficient for persistence. On
	 * platforms without hardware persistence guarantees, explicit
	 * cache line flushes (clflush/clwb) would be needed per
	 * cache line — not yet implemented.
	 */
	smp_wmb();
}
