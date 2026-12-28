// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs image validation
 *
 * daxfs_validate_super() checks the layout every pointer into the image is
 * built from, and runs on every mount. The 'validate' mount option adds
 * daxfs_validate_base_image(), which walks every base inode.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/overflow.h>
#include "daxfs.h"

static inline bool check_add_overflow_u64(u64 a, u64 b, u64 *result)
{
	return check_add_overflow(a, b, result);
}

static inline bool daxfs_valid_file_type(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:
	case S_IFDIR:
	case S_IFLNK:
		return true;
	default:
		return false;
	}
}

static inline bool regions_overlap(u64 a_start, u64 a_size,
				   u64 b_start, u64 b_size)
{
	if (a_size == 0 || b_size == 0)
		return false;
	return a_start < b_start + b_size && b_start < a_start + a_size;
}

/* An array that must sit between a region's header and its end */
static inline bool array_in_region(u64 off, u64 len, u64 hdr_size,
				   u64 region_size)
{
	return off >= hdr_size && off <= region_size &&
	       len <= region_size - off;
}

/*
 * Validate the base image structure for security (flat directory format).
 * Reads layout fields from the main superblock.
 */
int daxfs_validate_base_image(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 base_offset = le64_to_cpu(super->base_offset);
	u64 inode_offset, data_offset;
	u32 inode_count, root_mode, i;
	bool pcache_present = le64_to_cpu(super->pcache_offset) != 0;

	if (!base_offset)
		return 0;

	inode_offset = le64_to_cpu(super->inode_offset);
	data_offset = le64_to_cpu(super->data_offset);
	inode_count = le32_to_cpu(super->inode_count);

	root_mode = le32_to_cpu(
		info->base_inodes[le32_to_cpu(super->root_inode) - 1].mode);
	if (!S_ISDIR(root_mode)) {
		pr_err("daxfs: root inode is not a directory\n");
		return -EINVAL;
	}

	for (i = 0; i < inode_count; i++) {
		struct daxfs_base_inode *raw = &info->base_inodes[i];
		u64 file_data_offset = le64_to_cpu(raw->data_offset);
		u64 file_size = le64_to_cpu(raw->size);
		u32 mode = le32_to_cpu(raw->mode);

		if (!daxfs_valid_file_type(mode)) {
			pr_err("daxfs: inode %u has unsupported file type 0%o\n",
			       i + 1, (mode & S_IFMT) >> 12);
			return -EINVAL;
		}

		if (file_size > 0) {
			if (pcache_present && S_ISREG(mode)) {
				/*
				 * Split/export regular file: its bytes live in
				 * the backing store and are read through the
				 * pcache, not the base image, so base-image
				 * bounds do not apply. The pcache tag packs the
				 * page offset into DAXFS_PGOFF_BITS,
				 * so the file's last page,
				 * (data_offset + size - 1) >> PAGE_SHIFT, must
				 * stay within range or reads alias an earlier
				 * page and silently return corrupt data
				 * (data_offset is 0 in export mode, the
				 * cumulative backing offset in split mode).
				 */
				u64 last_byte, last_pgoff;

				if (check_add_overflow_u64(file_data_offset,
							   file_size - 1,
							   &last_byte)) {
					pr_err("daxfs: inode %u data offset overflow\n",
					       i + 1);
					return -EINVAL;
				}

				last_pgoff = last_byte >> PAGE_SHIFT;
				if (last_pgoff > DAXFS_MAX_PGOFF) {
					pr_err("daxfs: inode %u page offset %llu exceeds split-mode max %llu\n",
					       i + 1, last_pgoff,
					       (u64)DAXFS_MAX_PGOFF);
					return -EINVAL;
				}
			} else if (!daxfs_valid_base_offset(info,
							    file_data_offset,
							    file_size)) {
				/*
				 * Inline data (static regular files, dirs,
				 * symlinks) must fit within the base image.
				 */
				pr_err("daxfs: inode %u has invalid data offset\n",
				       i + 1);
				return -EINVAL;
			}
		}

		if (S_ISDIR(mode) && file_size > 0) {
			u64 num_entries_u64;
			u32 num_entries;
			u32 j;
			struct daxfs_dirent *dirents;
			u64 dirent_offset;

			if (file_size % DAXFS_DIRENT_SIZE != 0) {
				pr_err("daxfs: dir inode %u has invalid size\n", i + 1);
				return -EINVAL;
			}

			num_entries_u64 = file_size / DAXFS_DIRENT_SIZE;
			if (num_entries_u64 > U32_MAX) {
				pr_err("daxfs: dir inode %u has too many entries\n", i + 1);
				return -EINVAL;
			}
			num_entries = (u32)num_entries_u64;

			if (check_add_overflow_u64(base_offset, file_data_offset,
						   &dirent_offset)) {
				pr_err("daxfs: dir inode %u offset overflow\n", i + 1);
				return -EINVAL;
			}

			dirents = daxfs_mem_ptr(info, dirent_offset, file_size);
			if (!dirents) {
				pr_err("daxfs: dir inode %u exceeds image bounds\n", i + 1);
				return -EINVAL;
			}

			for (j = 0; j < num_entries; j++) {
				struct daxfs_dirent *de = &dirents[j];
				u32 child_ino = le32_to_cpu(de->ino);
				u16 name_len = le16_to_cpu(de->name_len);

				if (child_ino < 1 || child_ino > inode_count) {
					pr_err("daxfs: dir %u entry %u has invalid ino\n",
					       i + 1, j);
					return -EINVAL;
				}

				if (name_len == 0 || name_len > DAXFS_NAME_MAX) {
					pr_err("daxfs: dir %u entry %u has invalid name length\n",
					       i + 1, j);
					return -EINVAL;
				}

				/* Reject path separators and "."/"..". */
				if (memchr(de->name, '/', name_len) ||
				    (name_len == 1 && de->name[0] == '.') ||
				    (name_len == 2 && de->name[0] == '.' &&
				     de->name[1] == '.')) {
					pr_err("daxfs: dir %u entry %u has unsafe name\n",
					       i + 1, j);
					return -EINVAL;
				}
			}
		}
	}

	return 0;
}

static int daxfs_validate_base_layout(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 offset = le64_to_cpu(super->base_offset);
	u64 size = le64_to_cpu(super->base_size);
	u64 inode_offset = le64_to_cpu(super->inode_offset);
	u32 inode_count = le32_to_cpu(super->inode_count);
	u32 root_ino = le32_to_cpu(super->root_inode);

	if (!offset)
		return 0;

	if (!daxfs_valid_offset(info, offset, size)) {
		pr_err("daxfs: base image region exceeds image bounds\n");
		return -EINVAL;
	}

	if (inode_count == 0) {
		pr_err("daxfs: base image has no inodes\n");
		return -EINVAL;
	}

	if ((super->overlay_offset && inode_count > DAXFS_MAX_INO) ||
	    (super->pcache_offset && inode_count > PCACHE_MAX_INO)) {
		pr_err("daxfs: too many inodes for an overlay or a pcache\n");
		return -EINVAL;
	}

	if (!array_in_region(inode_offset, (u64)inode_count * DAXFS_INODE_SIZE,
			     0, size)) {
		pr_err("daxfs: inode table exceeds base image bounds\n");
		return -EINVAL;
	}

	if (root_ino < 1 || root_ino > inode_count) {
		pr_err("daxfs: invalid root inode number\n");
		return -EINVAL;
	}

	return 0;
}

static int daxfs_validate_overlay(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 offset = le64_to_cpu(super->overlay_offset);
	u64 size = le64_to_cpu(super->overlay_size);
	u32 bucket_count = le32_to_cpu(super->overlay_bucket_count);
	struct daxfs_overlay_header *hdr;
	u64 bucket_off, bucket_len, pool_off, pool_len, min_size;

	if (!offset)
		return 0;

	hdr = daxfs_mem_ptr(info, offset, size);
	if (!hdr) {
		pr_err("daxfs: overlay region exceeds image bounds\n");
		return -EINVAL;
	}

	if (!bucket_count || !is_power_of_2(bucket_count)) {
		pr_err("daxfs: overlay bucket_count %u not power of 2\n",
		       bucket_count);
		return -EINVAL;
	}

	bucket_len = (u64)bucket_count * sizeof(struct daxfs_overlay_bucket);
	min_size = info->block_size + ALIGN(bucket_len, info->block_size);
	if (size < min_size) {
		pr_err("daxfs: overlay region too small (%llu < %llu)\n",
		       size, min_size);
		return -EINVAL;
	}

	bucket_off = le64_to_cpu(hdr->bucket_offset);
	pool_off = le64_to_cpu(hdr->pool_offset);
	pool_len = le64_to_cpu(hdr->pool_size);

	if (!array_in_region(bucket_off, bucket_len, sizeof(*hdr), size) ||
	    !array_in_region(pool_off, pool_len, sizeof(*hdr), size) ||
	    regions_overlap(bucket_off, bucket_len, pool_off, pool_len)) {
		pr_err("daxfs: overlay buckets or pool out of place\n");
		return -EINVAL;
	}

	return 0;
}

static int daxfs_validate_pcache(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 offset = le64_to_cpu(super->pcache_offset);
	u64 size = le64_to_cpu(super->pcache_size);
	u32 slot_count = le32_to_cpu(super->pcache_slot_count);
	struct daxfs_pcache_header *hdr;
	u64 meta_off, meta_len, data_off, data_len, min_size;

	if (!offset)
		return 0;

	hdr = daxfs_mem_ptr(info, offset, size);
	if (!hdr) {
		pr_err("daxfs: pcache region exceeds image bounds\n");
		return -EINVAL;
	}

	if (!slot_count || !is_power_of_2(slot_count)) {
		pr_err("daxfs: pcache slot_count %u not power of 2\n",
		       slot_count);
		return -EINVAL;
	}

	if (slot_count < PCACHE_PROBE_LEN) {
		pr_err("daxfs: pcache slot_count %u < probe length %u\n",
		       slot_count, PCACHE_PROBE_LEN);
		return -EINVAL;
	}

	meta_len = (u64)slot_count * sizeof(struct daxfs_pcache_slot);
	data_len = (u64)slot_count * info->block_size;
	min_size = info->block_size + ALIGN(meta_len, info->block_size) +
		   data_len;
	if (size < min_size) {
		pr_err("daxfs: pcache region too small (%llu < %llu)\n",
		       size, min_size);
		return -EINVAL;
	}

	meta_off = le64_to_cpu(hdr->slot_meta_offset);
	data_off = le64_to_cpu(hdr->slot_data_offset);

	if (!array_in_region(meta_off, meta_len, sizeof(*hdr), size) ||
	    !array_in_region(data_off, data_len, sizeof(*hdr), size) ||
	    regions_overlap(meta_off, meta_len, data_off, data_len)) {
		pr_err("daxfs: pcache slot arrays out of place\n");
		return -EINVAL;
	}

	return 0;
}

/* Every pointer into the image is built from what this checks */
int daxfs_validate_super(struct daxfs_info *info)
{
	u64 base_offset = le64_to_cpu(info->super->base_offset);
	u64 base_size = le64_to_cpu(info->super->base_size);
	u64 overlay_offset = le64_to_cpu(info->super->overlay_offset);
	u64 overlay_size = le64_to_cpu(info->super->overlay_size);
	u64 pcache_offset = le64_to_cpu(info->super->pcache_offset);
	u64 pcache_size = le64_to_cpu(info->super->pcache_size);
	u64 super_size = sizeof(struct daxfs_super);
	int ret;

	ret = daxfs_validate_base_layout(info);
	if (!ret)
		ret = daxfs_validate_overlay(info);
	if (!ret)
		ret = daxfs_validate_pcache(info);
	if (ret)
		return ret;

	/* Validate regions don't overlap */
	if (base_size > 0 && regions_overlap(0, super_size, base_offset, base_size)) {
		pr_err("daxfs: base image overlaps superblock\n");
		return -EINVAL;
	}

	if (overlay_size > 0 && regions_overlap(0, super_size,
						overlay_offset, overlay_size)) {
		pr_err("daxfs: overlay overlaps superblock\n");
		return -EINVAL;
	}

	if (pcache_size > 0 && regions_overlap(0, super_size,
					       pcache_offset, pcache_size)) {
		pr_err("daxfs: pcache region overlaps superblock\n");
		return -EINVAL;
	}

	if (base_size > 0 && overlay_size > 0 &&
	    regions_overlap(base_offset, base_size,
			    overlay_offset, overlay_size)) {
		pr_err("daxfs: base image overlaps overlay\n");
		return -EINVAL;
	}

	if (base_size > 0 && pcache_size > 0 &&
	    regions_overlap(base_offset, base_size,
			    pcache_offset, pcache_size)) {
		pr_err("daxfs: base image overlaps pcache region\n");
		return -EINVAL;
	}

	if (overlay_size > 0 && pcache_size > 0 &&
	    regions_overlap(overlay_offset, overlay_size,
			    pcache_offset, pcache_size)) {
		pr_err("daxfs: overlay overlaps pcache region\n");
		return -EINVAL;
	}

	return 0;
}
