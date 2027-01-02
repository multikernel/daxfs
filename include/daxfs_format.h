/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * daxfs region format, shared by the kernel module and the tools
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */
#ifndef _DAXFS_FORMAT_H
#define _DAXFS_FORMAT_H

#include <linux/types.h>
#include <linux/ioctl.h>

/* Get a dma-buf fd for the region of this mount */
#define DAXFS_IOC_GET_DMABUF	_IO('D', 1)
/* The participant with this id has stopped for good, clean up after it */
#define DAXFS_IOC_DECLARE_DEAD	_IOW('D', 2, __u64)

#define DAXFS_SUPER_MAGIC	0x64617835	/* "dax5" */
#define DAXFS_VERSION		13
#define DAXFS_NAME_MAX		255
#define DAXFS_ROOT_INO		1
#define DAXFS_STAGE_DIR		".daxfs"

/*
 * A region is one tree and one page cache in front of a host directory:
 *
 *   [super]
 *   tree:  [buckets][inodes][names][symlink targets]
 *   cache: [sets][pins][fill bitmap][data]
 *
 * Inodes and names start on a cache line and fill whole ones, so that kernels
 * that change different files do not compete for the same line.
 */
#define DAXFS_CACHE_LINE	64

/*
 * A participant is one mount of the region. Its id is never used twice, and
 * is what it stores in the locks it takes: a counter in bits[62:8] and its
 * index in the participant table plus one in bits[7:0].
 */
#define DAXFS_MAX_PARTICIPANTS		63	/* inode entries have a bit for each */
#define DAXFS_DEFAULT_PARTICIPANTS	16
#define DAXFS_ID_MAKE(count, idx)	(((__u64)(count) << 8) | ((idx) + 1))
#define DAXFS_ID_IDX(id)		((__u32)((id) & 0xff) - 1)
#define DAXFS_ID_DEAD			(1ULL << 63)

struct daxfs_participant {
	__le64 id;		/* 0 if free, with DAXFS_ID_DEAD until recovered */
	__le64 beat;		/* Counts up while the participant lives */
	__u8   reserved[16];
};

struct daxfs_super {
	__le32 magic;
	__le32 version;
	__le32 block_size;		/* Page size of every kernel that mounts it */
	__le32 participant_count;
	__le64 total_size;
	__le64 fsid;			/* Random, names files in DAXFS_STAGE_DIR */

	__le64 bucket_offset;
	__le64 inode_offset;
	__le64 name_offset;
	__le64 link_offset;		/* Symlink targets */
	__le64 link_size;
	__le64 set_offset;
	__le64 pin_offset;
	__le64 fill_offset;
	__le64 data_offset;
	__le32 bucket_count;		/* Power of 2 */
	__le32 set_count;
	__le32 max_inodes;
	__le32 max_names;
	__u8   reserved0[8];

	__le64 link_alloc;		/* First byte never handed out */
	__le64 next_ino;		/* First inode never used */
	__le64 next_name;		/* The same for names */
	__le64 free_inode;		/* Stack of deleted inodes */
	__le64 id_count;
	__le64 recover_lock;
	__le64 storage;			/* Participant that does the disk I/O */
	__le64 unlink_count;		/* Counts up when an inode loses its last name */
	__le64 free_name;		/* Stack of names that can be used again */

	__le64 sync_req;		/* A flush was asked for */
	__le64 sync_done;		/* All changes up to this request are handled */
	__le64 sync_failed;		/* The last request that had an error */
	__le64 host_blocks;		/* Space on the host, in block_size units */
	__le64 host_bfree;
	__le64 host_bavail;
	__le64 retired;			/* List of names that inodes may still refer to */
	__le64 name_epoch;		/* Counts up before names are used again */
	__le64 host_unclean;		/* Not 0 until the disk I/O ends cleanly */
	__u8   reserved2[1776];

	struct daxfs_participant participants[64];
};
_Static_assert(sizeof(struct daxfs_super) == 4096, "superblock is 4 KB");

/*
 * ============================================================================
 * Tree
 * ============================================================================
 *
 * An array of inodes, and one of directory entries. Both count from 1, and 0 is
 * none. A hash table finds a directory entry by its name: new ones go to the
 * head of the chain of their bucket, with a cmpxchg.
 *
 * A deleted name is a directory entry without a child. Only the participant
 * that does the disk I/O takes them out, in these steps:
 *
 * 1. Remove it from its bucket and its directory, and put it on retired.
 * 2. Increment name_epoch.
 * 3. Put it on free_name, unless an inode still refers to it.
 *
 * Lookups take no locks, so they may be at an entry while it is used for
 * another name. They read name_epoch before and after, and start over if it has
 * changed.
 */

struct daxfs_bucket {
	__le64 head;		/* Number of the first name */
};

/* MurmurHash3 finalizer */
static inline __u64 daxfs_hash(__u64 key)
{
	key ^= key >> 33;
	key *= 0xff51afd7ed558ccdULL;
	key ^= key >> 33;
	key *= 0xc4ceb9fe1a85ec53ULL;
	key ^= key >> 33;
	return key;
}

/* FNV-1a of the parent and the name, mixed for the low bits to be usable */
static inline __u64 daxfs_name_hash(__u64 parent_ino, const char *name,
				    unsigned int len)
{
	__u64 hash = 0xcbf29ce484222325ULL;
	unsigned int i;

	for (i = 0; i < 8; i++) {
		hash ^= (parent_ino >> (i * 8)) & 0xff;
		hash *= 0x100000001b3ULL;
	}
	for (i = 0; i < len; i++) {
		hash ^= (unsigned char)name[i];
		hash *= 0x100000001b3ULL;
	}
	return daxfs_hash(hash);
}

/*
 * What a directory entry points at, 0 if the name is deleted: the file type in
 * bits[63:60], the generation of the inode in bits[59:32] and its number in
 * bits[31:0]. They share a word so that one store changes the name.
 */
#define DAXFS_CHILD_NONE	0
#define DAXFS_GEN_MASK		0xfffffffU
#define DAXFS_CHILD_MAKE(mode, gen, ino)	\
	(((__u64)(((mode) & 0170000) >> 12) << 60) | \
	 ((__u64)((gen) & DAXFS_GEN_MASK) << 32) | (ino))
#define DAXFS_CHILD_MODE(c)	((__u32)((c) >> 60) << 12)
#define DAXFS_CHILD_GEN(c)	((__u32)((c) >> 32) & DAXFS_GEN_MASK)
#define DAXFS_CHILD_INO(c)	((c) & 0xffffffffULL)

/* Where the host file of an inode is: the number of a name, or */
#define DAXFS_HOST_NONE		0
#define DAXFS_HOST_STAGED	(~0ULL)	/* In DAXFS_STAGE_DIR */

/* Inode flags */
#define DAXFS_INODE_HARDLINK	(1 << 0)	/* Came with several names */
#define DAXFS_INODE_FREE	(1 << 1)	/* On the free_inode stack */
#define DAXFS_INODE_NEW		(1 << 2)	/* Host file may not be on disk yet */

struct daxfs_inode_entry {
	__le32 mode;
	__le32 uid;
	__le32 gid;
	__le32 nlink;		/* 1 for a directory, 0 if deleted */
	__le32 flags;
	__le32 gen;
	__le64 ino;		/* 0 if never used */
	__le64 size;
	__le64 mtime;		/* Signed ns since the epoch */
	__le64 ctime;

	__le64 lock;		/* Id of the participant that holds it, or 0 */
	__le64 users;		/* One bit per participant that has it in memory */
	__le64 flock;		/* One bit per holder, and DAXFS_FLOCK_EX */
	__le64 name;		/* Number of the directory entry */
	__le64 next_name;	/* The same, where a rename in progress goes */

	__le64 host_name;	/* DAXFS_HOST_* or a name */
	__le64 host_ino;
	__le64 host_valid;	/* The file reads as zeros past this */
	__le64 change;		/* Counts up with every change but to data */
	__le64 clean;		/* Value of change that the host has */

	__le64 children;	/* Directory: first entry */
	__le64 link;		/* Symlink: where the target is, from link_offset */
	__le64 link_cap;	/* Room there, outlives the inode */
	__le64 next_free;
	__u8   reserved[24];
};
#define DAXFS_FLOCK_EX		(1ULL << 63)

struct daxfs_dirent_entry {
	__le64 next;		/* Next entry in the bucket */
	__le64 parent_ino;
	__le64 child;		/* DAXFS_CHILD_* */
	__le64 host;		/* Inode number of the file with this name on the host */
	__le64 dir_next;	/* Next entry of the directory, with a lower number */
	__le64 next_free;	/* On retired or free_name */
	__le32 name_len;
	char   name[DAXFS_NAME_MAX + 1];
	__u8   reserved[12];
};

_Static_assert(sizeof(struct daxfs_inode_entry) % DAXFS_CACHE_LINE == 0,
	       "inodes fill whole cache lines");
_Static_assert(sizeof(struct daxfs_dirent_entry) % DAXFS_CACHE_LINE == 0,
	       "names fill whole cache lines");

/* free_inode, free_name: a counter in the top half keeps a stale cmpxchg from succeeding */
#define DAXFS_FREE_MASK		0xffffffffULL

/*
 * ============================================================================
 * Page cache
 * ============================================================================
 *
 * A page can only be in the slots of one set, see tag_set() in cache.c. Whoever
 * puts a page in a slot holds the lock of the set, so there is never a second
 * copy.
 */

#define DAXFS_PGOFF_BITS	30
#define DAXFS_MAX_PGOFF		((1ULL << DAXFS_PGOFF_BITS) - 1)
#define DAXFS_MAX_INO		((1ULL << 32) - 1)

#define DAXFS_TAG_MAKE(ino, pgoff)	(((__u64)(ino) << DAXFS_PGOFF_BITS) | (pgoff))
#define DAXFS_TAG_INO(tag)		((tag) >> DAXFS_PGOFF_BITS)
#define DAXFS_TAG_PGOFF(tag)		((tag) & DAXFS_MAX_PGOFF)

#define DAXFS_SET_SLOTS		16

/* bits[3:0] of a slot state, with the index + 1 of the owner in bits[15:8] */
#define DAXFS_SLOT_FREE		0
#define DAXFS_SLOT_PENDING	1	/* The storage participant has to fill it */
#define DAXFS_SLOT_FILLING	2	/* The owner fills it */
#define DAXFS_SLOT_VALID	3
#define DAXFS_SLOT_EVICTING	4	/* The owner checks if anyone uses it */
#define DAXFS_SLOT_FAILED	5	/* Could not be read */
#define DAXFS_SLOT_STATE(v)	((v) & 0xf)
#define DAXFS_SLOT_DIRTY	(1 << 4)
#define DAXFS_SLOT_FLUSHING	(1 << 5)
#define DAXFS_SLOT_REDO		(1 << 6)	/* Truncated while being filled */
#define DAXFS_SLOT_ACCESSED	(1 << 7)
#define DAXFS_SLOT_OWNER(idx)	(((__u64)(idx) + 1) << 8)
#define DAXFS_SLOT_OWNER_MASK	0xff00ULL

struct daxfs_slot {
	__le64 state;
	__le64 tag;
};

struct daxfs_set {
	__le64 lock;
	__le32 hand;		/* Slot where the search for one to evict goes on */
	__u8   reserved[52];
	struct daxfs_slot slots[DAXFS_SET_SLOTS];
};

/*
 * Each slot has one __le32 for every participant, its number of pins in
 * bits[15:0] and of write pins in bits[31:16]. A page is not evicted while
 * it has either, and counts as dirty while it has a write pin.
 */
#define DAXFS_PIN_READ		1U
#define DAXFS_PIN_WRITE		(1U << 16)
#define DAXFS_PIN_WRITERS(v)	((v) >> 16)

#endif /* _DAXFS_FORMAT_H */
