/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * daxfs on-disk format definitions
 *
 * Shared between kernel module and user-space tools (e.g., mkfs.daxfs).
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */
#ifndef _DAXFS_FORMAT_H
#define _DAXFS_FORMAT_H

#include <linux/types.h>
#include <linux/ioctl.h>

/* ioctl commands */
#define DAXFS_IOC_GET_DMABUF	_IO('D', 1)	/* Get dma-buf fd for this mount */

#define DAXFS_SUPER_MAGIC	0x64617835	/* "dax5" */
#define DAXFS_VERSION		9
#define DAXFS_MIN_BLOCK_SIZE	4096	/* Minimum (superblock/header padding) */
#define DAXFS_INODE_SIZE	64
#define DAXFS_NAME_MAX		255
#define DAXFS_DIRENT_SIZE	272
#define DAXFS_ROOT_INO		1

/*
 * Superblock - 4KB struct at offset 0, occupies one block (block_size bytes)
 *
 * On-DAX Layout:
 * [ Superblock (block_size) | Base Image (optional) | Overlay (optional) | Page Cache (optional) ]
 *
 * All layout metadata lives here - region headers only carry magic/version
 * for validation, not duplicated layout fields.
 */
struct daxfs_super {
	__le32 magic;			/* DAXFS_SUPER_MAGIC */
	__le32 version;			/* DAXFS_VERSION */
	__le32 block_size;		/* Native page size at mkfs time */
	__le32 reserved0;
	__le64 total_size;

	/* Base image (optional embedded read-only image) */
	__le64 base_offset;		/* Offset to base image (0 if none) */
	__le64 base_size;
	__le64 inode_offset;		/* Offset to inode table (relative to base_offset) */
	__le32 inode_count;		/* Number of inodes */
	__le32 root_inode;		/* Root directory inode number */
	__le64 data_offset;		/* Offset to file data area (relative to base_offset) */

	/* Hash overlay region (optional, enables writes) */
	__le64 overlay_offset;		/* Offset to overlay region (0 if none) */
	__le64 overlay_size;		/* Total size of overlay region */
	__le32 overlay_bucket_count;	/* Number of buckets (power of 2) */
	__le32 overlay_bucket_shift;	/* log2(bucket_count) */

	/* Page cache for backing store mode */
	__le64 pcache_offset;		/* Offset to page cache region (0 = no cache) */
	__le64 pcache_size;		/* Total size of page cache region */
	__le32 pcache_slot_count;	/* Number of cache slots */
	__le32 pcache_hash_shift;	/* log2(slot_count) for masking */

	__u8   reserved[3984];		/* Pad to 4KB */
};

/*
 * ============================================================================
 * Base Image Format (embedded read-only snapshot)
 * ============================================================================
 *
 * The base image is an optional embedded read-only filesystem image
 * that provides the initial state. New changes are stored in the overlay.
 *
 * Layout within base region (no sub-header):
 *   [Inode table] [File/dir/symlink data]
 *
 * Flat directories: directory contents are stored as an array of
 * daxfs_dirent entries in the data area. No linked lists, no string
 * table - names are stored directly in directory entries.
 */

/*
 * Base image inode - fixed size for simple indexing (64 bytes)
 *
 * For directories: data_offset points to array of daxfs_dirent,
 *                  size = number of entries * DAXFS_DIRENT_SIZE
 * For regular files: data_offset points to file data, size = file size
 * For symlinks: data_offset points to target string (null-terminated),
 *               size = target length (excluding null)
 */
struct daxfs_base_inode {
	__le32 ino;		/* Inode number (1-based) */
	__le32 mode;		/* File type and permissions */
	__le32 uid;		/* Owner UID */
	__le32 gid;		/* Owner GID */
	__le64 size;		/* Size in bytes (see above) */
	__le64 data_offset;	/* Offset to data (relative to base) */
	__le32 nlink;		/* Link count */
	__le32 reserved0;
	__le64 mtime;		/* Signed ns since the epoch */
	__le64 ctime;		/* Signed ns since the epoch */
	__u8   reserved[8];	/* Pad to DAXFS_INODE_SIZE (64 bytes) */
};

/*
 * Directory entry - fixed size for simple validation
 *
 * Directories store an array of these entries at their data_offset.
 * Names are stored inline, no string table needed.
 */
struct daxfs_dirent {
	__le32 ino;			/* Child inode number */
	__le32 mode;			/* Child file type and permissions */
	__le16 name_len;		/* Actual name length */
	__u8   reserved[6];		/* Padding */
	char   name[DAXFS_NAME_MAX + 1]; /* Name (not null-terminated, use name_len) */
};
_Static_assert(sizeof(struct daxfs_dirent) == DAXFS_DIRENT_SIZE,
	       "directories are arrays of struct daxfs_dirent");

/*
 * ============================================================================
 * Hash Overlay (CAS-based, lock-free writes for multi-kernel access)
 * ============================================================================
 *
 * Open-addressing hash table on DAX memory. A bucket is claimed by a
 * cmpxchg on state_key, then its entry is published by one on value.
 *
 * Pool entries are bump-allocated from a contiguous region after
 * the bucket array.
 */

#define DAXFS_OVERLAY_MAGIC	0x6f766c79	/* "ovly" */
#define DAXFS_OVERLAY_VERSION	8

/* Entry types, stored in keys and in pool entries other than data pages */
#define DAXFS_OVL_INODE		1
#define DAXFS_OVL_DATA		2
#define DAXFS_OVL_DIRENT	3
#define DAXFS_OVL_DIRLIST	4	/* Per-directory dirent list head */

/*
 * What a dirent points at: the file type (S_IFMT bits) in bits[63:32] and the
 * inode number in bits[31:0]. They share a word so that a single CAS creates,
 * replaces or deletes a name, and only one of several racing kernels wins.
 */
#define DAXFS_OVL_CHILD_NONE		0	/* The name is deleted */
#define DAXFS_OVL_CHILD_MAKE(mode, ino)	\
	(((__u64)((mode) & 0170000) << 32) | (ino))
#define DAXFS_OVL_CHILD_MODE(v)		((__u32)((v) >> 32))
#define DAXFS_OVL_CHILD_INO(v)		((v) & 0xffffffffULL)

/* Inode flags */
#define DAXFS_OVL_INODE_NO_BASE		(1 << 0)	/* Base data truncated away */

/* Sentinel for end of dirent hash collision chain */
#define DAXFS_OVL_NO_NEXT		(((__u64)-1))

/* Sentinel for empty free list / end of free chain */
#define DAXFS_OVL_FREE_END		(((__u64)-1))

/*
 * Bucket: 16 bytes, open addressing with linear probing.
 * state_key: bit[0] = state (FREE=0, USED=1), bits[63:1] = key
 */
struct daxfs_overlay_bucket {
	__le64 state_key;	/* CAS target: bit0=USED, bits[63:1]=key */
	__le64 value;		/* CAS target: bit0=SET, rest=pool offset */
};

#define DAXFS_OVL_FREE		0
#define DAXFS_OVL_USED		1

#define DAXFS_OVL_STATE(v)	((v) & 1)
#define DAXFS_OVL_KEY(v)	((v) >> 1)
#define DAXFS_OVL_MAKE(state, key)	(((key) << 1) | (state))

/*
 * A claimed bucket has no entry until its value is set. Pool offsets are
 * 8-byte aligned, so bit 0 tells offset 0 from no value.
 */
#define DAXFS_OVL_VALUE_UNSET		0
#define DAXFS_OVL_VALUE_MAKE(off)	((off) | 1)
#define DAXFS_OVL_VALUE_OFF(v)		((v) & ~(__u64)1)

/*
 * A page of a file is named by (ino << 30) | pgoff, in overlay keys and in
 * page cache tags. With 4 KB pages a file can grow to 4 TB, and there can be
 * 2^30 inodes. The last two page offsets are sentinels in overlay keys.
 */
#define DAXFS_PGOFF_BITS		30
#define DAXFS_PGOFF_MASK		((1ULL << DAXFS_PGOFF_BITS) - 1)
#define DAXFS_MAX_PGOFF			(DAXFS_PGOFF_MASK - 2)
#define DAXFS_MAX_INO			((1ULL << 30) - 1)

#define DAXFS_PAGE_ID(ino, pgoff)	\
	(((__u64)(ino) << DAXFS_PGOFF_BITS) | ((pgoff) & DAXFS_PGOFF_MASK))

/*
 * Key encoding (63 bits): the entry type in bits[62:60], then
 *   DATA:    DAXFS_PAGE_ID(ino, pgoff)     pgoff up to DAXFS_MAX_PGOFF
 *   INODE:   DAXFS_PAGE_ID(ino, sentinel)
 *   DIRLIST: DAXFS_PAGE_ID(ino, sentinel)
 *   DIRENT:  hash(parent_ino, name)        60 bits of FNV-1a
 *
 * Users choose names, and FNV-1a is easy to invert. The type keeps a name
 * from being picked to match the key of another file's inode or data.
 */
#define DAXFS_OVL_KEY_TYPE_SHIFT		60
#define DAXFS_OVL_KEY_MAKE(type, id)		\
	(((__u64)(type) << DAXFS_OVL_KEY_TYPE_SHIFT) | \
	 ((id) & ((1ULL << DAXFS_OVL_KEY_TYPE_SHIFT) - 1)))
#define DAXFS_OVL_KEY_TYPE(key)			((key) >> DAXFS_OVL_KEY_TYPE_SHIFT)
#define DAXFS_OVL_KEY_PGOFF(key)		((key) & DAXFS_PGOFF_MASK)

#define DAXFS_OVL_PGOFF_INODE			DAXFS_PGOFF_MASK
#define DAXFS_OVL_PGOFF_DIRLIST			(DAXFS_PGOFF_MASK - 1)

#define DAXFS_OVL_KEY_DATA(ino, pgoff)		\
	DAXFS_OVL_KEY_MAKE(DAXFS_OVL_DATA, DAXFS_PAGE_ID(ino, pgoff))
#define DAXFS_OVL_KEY_INODE(ino)		\
	DAXFS_OVL_KEY_MAKE(DAXFS_OVL_INODE, \
			   DAXFS_PAGE_ID(ino, DAXFS_OVL_PGOFF_INODE))
#define DAXFS_OVL_KEY_DIRLIST(ino)		\
	DAXFS_OVL_KEY_MAKE(DAXFS_OVL_DIRLIST, \
			   DAXFS_PAGE_ID(ino, DAXFS_OVL_PGOFF_DIRLIST))
#define DAXFS_OVL_KEY_DIRENT(hash)		\
	DAXFS_OVL_KEY_MAKE(DAXFS_OVL_DIRENT, hash)

/*
 * First bucket to probe for a key, before masking with bucket_count - 1.
 * The low bits of a key are the page offset, the same for every inode
 * entry, so mix all bits into them (MurmurHash3 finalizer).
 */
static inline __u64 daxfs_ovl_hash(__u64 key)
{
	key ^= key >> 33;
	key *= 0xff51afd7ed558ccdULL;
	key ^= key >> 33;
	key *= 0xc4ceb9fe1a85ec53ULL;
	key ^= key >> 33;
	return key;
}

/*
 * Overlay header — 4KB, at overlay_offset
 *
 * Bucket count/shift are in the main superblock.
 * This header carries magic/version for validation plus
 * runtime-mutable fields (pool_alloc, next_ino).
 */
struct daxfs_overlay_header {
	__le32 magic;			/* DAXFS_OVERLAY_MAGIC */
	__le32 version;			/* DAXFS_OVERLAY_VERSION */
	__le64 bucket_offset;		/* From overlay start */
	__le64 pool_offset;		/* From overlay start */
	__le64 pool_size;		/* Total pool capacity */
	__le64 pool_alloc;		/* Atomic bump allocator (next free byte) */
	__le64 next_ino;		/* Atomic inode counter */

	/*
	 * Per-size-class free lists for pool entry recycling.
	 * Each is a CAS-based stack head (pool offset, or
	 * DAXFS_OVL_FREE_END if empty). Freed entries reuse
	 * their first 8 bytes as the next-free pointer.
	 */
	__le64 free_inode;		/* Free list: inode entries */
	__le64 free_data;		/* Free list: data page entries */
	__le64 free_dirent;		/* Free list: dirent entries */

	__u8   reserved[4096 - 72];	/* Pad to 4KB */
};

/*
 * Pool entries (variable size, bump-allocated)
 */
struct daxfs_ovl_inode_entry {
	__le32 type;		/* DAXFS_OVL_INODE */
	__le32 mode;
	__le32 uid;
	__le32 gid;
	__le64 size;
	__le32 nlink;
	__le32 flags;
	/*
	 * Signed ns since the epoch, in one word each so that another kernel
	 * never sees half an update.
	 */
	__le64 mtime;
	__le64 ctime;
};

/*
 * Data page entries are raw block_size allocations in the pool
 * with no header. This makes consecutively allocated pages
 * contiguous in memory, enabling large sequential reads.
 * The entry type is inferred from the hash key encoding.
 *
 * Free-list recycling reuses the first 8 bytes of the page
 * as the next-free pointer (same as other entry types).
 */

struct daxfs_ovl_dirent_entry {
	__le32 type;		/* DAXFS_OVL_DIRENT */
	__le16 name_len;
	__u8   reserved[2];
	__le64 parent_ino;
	__le64 child;		/* CAS target: DAXFS_OVL_CHILD_* */
	__le64 next;		/* Pool offset of next entry in hash chain,
				 * DAXFS_OVL_NO_NEXT = end of chain */
	__le64 dir_next;	/* Next dirent in same directory's list,
				 * DAXFS_OVL_NO_NEXT = end of list */
	char   name[DAXFS_NAME_MAX + 1]; /* Null-terminated */
};

/*
 * Per-directory dirent list head — links all overlay dirents in one
 * directory for O(n) readdir instead of O(bucket_count).
 *
 * Keyed by DAXFS_OVL_KEY_DIRLIST(parent_ino). The 'first' field is
 * the pool offset of the first dirent; new entries are CAS-prepended.
 */
struct daxfs_ovl_dirlist_entry {
	__le32 type;		/* DAXFS_OVL_DIRLIST */
	__le32 reserved;
	__le64 first;		/* Pool offset of first dirent, or
				 * DAXFS_OVL_NO_NEXT = empty */
};

/*
 * ============================================================================
 * Page Cache (shared across kernel instances via DAX memory)
 * ============================================================================
 *
 * Direct-mapped cache for backing store mode. Each backing file page maps
 * to exactly one cache slot via hash. 3-state machine with all transitions
 * via cmpxchg on DAX memory (no IPIs needed).
 *
 * Slot count/hash_shift are in the main superblock.
 *
 * Region layout:
 *   [pcache_header (block_size)]
 *   [slot_metadata (slot_count * 16B, padded to block_size)]
 *   [slot_data (slot_count * block_size)]
 */

#define DAXFS_PCACHE_MAGIC	0x70636163	/* "pcac" */
#define DAXFS_PCACHE_VERSION	3

/* Cache slot states (stored in bits[1:0] of state_tag) */
#define PCACHE_STATE_FREE	0	/* Slot empty, available */
#define PCACHE_STATE_PENDING	1	/* Claimed, needs host to fill */
#define PCACHE_STATE_VALID	2	/* Data ready */

/*
 * Packed state_tag layout (64 bits):
 *   bits[1:0]  = state (FREE/PENDING/VALID)
 *   bits[5:2]  = refcount (0-15 concurrent readers)
 *   bits[63:6] = tag
 *
 * Readers CAS-increment refcount to pin a slot during access.
 * Eviction only succeeds when refcount == 0.
 */
#define PCACHE_STATE(v)		((v) & 3)
#define PCACHE_REFCNT(v)	(((v) >> 2) & 0xF)
#define PCACHE_TAG(v)		((v) >> 6)
#define PCACHE_MAKE(state, tag)	(((tag) << 6) | (state))
#define PCACHE_REFCNT_INC	4	/* Add to state_tag to increment refcount */
#define PCACHE_REFCNT_MAX	15

/* The tag has 58 bits, which leaves 28 for the inode number */
#define PCACHE_TAG_MAKE(ino, pgoff)	DAXFS_PAGE_ID(ino, pgoff)
#define PCACHE_TAG_INO(tag)		((tag) >> DAXFS_PGOFF_BITS)
#define PCACHE_TAG_PGOFF(tag)		((tag) & DAXFS_PGOFF_MASK)
#define PCACHE_MAX_INO			((1ULL << (58 - DAXFS_PGOFF_BITS)) - 1)

#define PCACHE_PROBE_LEN	8
#define PCACHE_SWEEP_BATCH	64

/*
 * Page cache header — 4KB, at pcache_offset
 *
 * Slot count/hash_shift are in the main superblock.
 * This header carries magic/version for validation plus
 * runtime-mutable fields (evict_hand, pending_count).
 */
struct daxfs_pcache_header {		/* 4KB, at pcache_offset */
	__le32 magic;			/* DAXFS_PCACHE_MAGIC */
	__le32 version;			/* DAXFS_PCACHE_VERSION */
	__le64 slot_meta_offset;	/* From pcache_offset */
	__le64 slot_data_offset;	/* From pcache_offset */
	__le32 evict_hand;		/* Clock sweep position (atomic) */
	__le32 pending_count;		/* Atomic: PENDING slots outstanding */
	__u8   reserved[4096 - 32];
};

struct daxfs_pcache_slot {		/* 16 bytes per slot */
	__le64 state_tag;		/* bits[1:0] = state, bits[5:2] = refcount,
					 * bits[63:6] = tag. Packed so cmpxchg
					 * atomically updates all three. */
	__le32 ref_bit;			/* Clock algorithm: recently accessed */
	__le32 reserved;
};

#endif /* _DAXFS_FORMAT_H */
