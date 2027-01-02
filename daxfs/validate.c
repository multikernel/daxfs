// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs superblock validation
 *
 * Every pointer into the region is built from the layout in the superblock.
 * Numbers of inodes and names are checked when they are used, see tree.c.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/log2.h>
#include "daxfs.h"

/* Returns the array at @offset, which must start at or after *@end */
static void *next_array(struct daxfs_info *info, const char *name,
			__le64 offset, u64 len, u32 align, u64 *end)
{
	u64 total = le64_to_cpu(info->super->total_size);
	u64 off = le64_to_cpu(offset);

	if (!IS_ALIGNED(off, align) || !len || off < *end || off > total ||
	    len > total - off) {
		pr_err("daxfs: bad superblock: %s at 0x%llx, 0x%llx bytes\n",
		       name, off, len);
		return NULL;
	}
	*end = off + len;
	return info->mem + off;
}

/* Check the superblock, and set the pointers in @info from it */
int daxfs_validate_super(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u32 buckets;
	u64 end = sizeof(*super), count;

	if (le32_to_cpu(super->magic) != DAXFS_SUPER_MAGIC) {
		pr_err("daxfs: invalid magic 0x%x (expected 0x%x)\n",
		       le32_to_cpu(super->magic), DAXFS_SUPER_MAGIC);
		return -EINVAL;
	}
	if (le32_to_cpu(super->version) != DAXFS_VERSION) {
		pr_err("daxfs: unsupported version %u (expected %u)\n",
		       le32_to_cpu(super->version), DAXFS_VERSION);
		return -EINVAL;
	}
	if (le32_to_cpu(super->block_size) != PAGE_SIZE) {
		pr_err("daxfs: block size %u does not match the page size %lu\n",
		       le32_to_cpu(super->block_size), PAGE_SIZE);
		return -EINVAL;
	}
	if (le64_to_cpu(super->total_size) > info->size) {
		pr_err("daxfs: image of %llu bytes in a region of %zu\n",
		       le64_to_cpu(super->total_size), info->size);
		return -EINVAL;
	}

	info->participant_count = le32_to_cpu(super->participant_count);
	info->set_count = le32_to_cpu(super->set_count);
	info->max_inodes = le32_to_cpu(super->max_inodes);
	info->max_names = le32_to_cpu(super->max_names);
	info->link_size = le64_to_cpu(super->link_size);
	buckets = le32_to_cpu(super->bucket_count);

	if (!info->participant_count ||
	    info->participant_count > DAXFS_MAX_PARTICIPANTS ||
	    !is_power_of_2(buckets)) {
		pr_err("daxfs: bad superblock: %u participants, %u buckets\n",
		       info->participant_count, buckets);
		return -EINVAL;
	}
	info->bucket_mask = buckets - 1;
	count = daxfs_slot_count(info);

	info->buckets = next_array(info, "buckets", super->bucket_offset,
				   (u64)buckets * sizeof(*info->buckets), 8,
				   &end);
	if (!info->buckets)
		return -EINVAL;
	info->inodes = next_array(info, "inodes", super->inode_offset,
				  (u64)info->max_inodes * sizeof(*info->inodes),
				  DAXFS_CACHE_LINE, &end);
	if (!info->inodes)
		return -EINVAL;
	info->names = next_array(info, "names", super->name_offset,
				 (u64)info->max_names * sizeof(*info->names),
				 DAXFS_CACHE_LINE, &end);
	if (!info->names)
		return -EINVAL;
	info->links = next_array(info, "symlink targets", super->link_offset,
				 info->link_size, 8, &end);
	if (!info->links)
		return -EINVAL;
	info->sets = next_array(info, "cache sets", super->set_offset,
				(u64)info->set_count * sizeof(*info->sets), 8,
				&end);
	if (!info->sets)
		return -EINVAL;
	info->pins = next_array(info, "pins", super->pin_offset,
				count * info->participant_count *
				sizeof(*info->pins), 8, &end);
	if (!info->pins)
		return -EINVAL;
	info->fill = next_array(info, "fill bitmap", super->fill_offset,
				DIV_ROUND_UP(count, 64) * sizeof(*info->fill),
				8, &end);
	if (!info->fill)
		return -EINVAL;
	info->data = next_array(info, "cache data", super->data_offset,
				count << PAGE_SHIFT, PAGE_SIZE, &end);
	return info->data ? 0 : -EINVAL;
}
