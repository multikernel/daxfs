// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs tree: a hash table of inodes and names in shared memory
 *
 * Lookups take no locks. A name is added with its directory locked, and what
 * it points at changes with a single store.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include "daxfs.h"

/* No intact chain of entries with the same key is longer */
#define MAX_KEY_CHAIN	1024

void *daxfs_pool_ptr(struct daxfs_info *info, u64 ref, size_t size)
{
	u64 off = DAXFS_REF_OFF(ref);

	if (!(ref & 1) || !IS_ALIGNED(off, 8) || off >= info->pool_size ||
	    size > info->pool_size - off)
		return NULL;
	return info->pool + off;
}

u64 daxfs_pool_ref(struct daxfs_info *info, const void *entry)
{
	return DAXFS_REF_MAKE(entry - info->pool);
}

static void *pool_entry(struct daxfs_info *info, u64 ref, u32 type)
{
	size_t size = type == DAXFS_KEY_INODE ?
			sizeof(struct daxfs_inode_entry) :
			sizeof(struct daxfs_dirent_entry);
	__le32 *entry = daxfs_pool_ptr(info, ref, size);

	if (!entry || daxfs_load32(entry) != type) {
		pr_err_ratelimited("daxfs: reference 0x%llx to a bad entry\n",
				   ref);
		return NULL;
	}
	return entry;
}

/*
 * The VFS never creates other names, but the region may be corrupt, and the
 * flush makes host paths from them.
 */
static bool name_valid(const char *name, u32 len)
{
	if (!len || len > DAXFS_NAME_MAX)
		return false;
	if (name[0] == '.' && (len == 1 || (len == 2 && name[1] == '.')))
		return false;
	return !memchr(name, '/', len) && !memchr(name, '\0', len);
}

struct daxfs_dirent_entry *daxfs_tree_dirent_ref(struct daxfs_info *info,
						 u64 ref)
{
	struct daxfs_dirent_entry *de;

	de = pool_entry(info, ref, DAXFS_KEY_DIRENT);
	if (de && !name_valid(de->name, le32_to_cpu(de->name_len))) {
		pr_err_ratelimited("daxfs: bad name at 0x%llx\n", ref);
		return NULL;
	}
	return de;
}

/* Returns a reference to the first entry with @key, 0 if there is none */
static u64 hash_lookup(struct daxfs_info *info, u64 key)
{
	u32 idx = (u32)daxfs_hash(key);
	u32 i;

	for (i = 0; i <= info->bucket_mask; i++) {
		struct daxfs_bucket *b =
			&info->buckets[(idx + i) & info->bucket_mask];
		u64 state_key = daxfs_load64(&b->state_key);

		if (!state_key)
			break;
		if (state_key == DAXFS_BUCKET_MAKE(key))
			return daxfs_observe64(&b->value);
	}
	return DAXFS_REF_NONE;
}

/*
 * Returns 0, or -EEXIST if the key has an entry. Only the key of a bucket
 * ever writes its value, and anyone who inserts the key can, so a kernel that
 * dies between the two steps blocks nobody.
 */
static int hash_insert(struct daxfs_info *info, u64 key, u64 ref)
{
	u32 idx = (u32)daxfs_hash(key);
	u32 i;

	for (i = 0; i <= info->bucket_mask; i++) {
		struct daxfs_bucket *b =
			&info->buckets[(idx + i) & info->bucket_mask];
		u64 state_key = daxfs_load64(&b->state_key);

		if (!state_key)
			state_key = daxfs_cas64(&b->state_key, 0,
						DAXFS_BUCKET_MAKE(key)) ?:
				    DAXFS_BUCKET_MAKE(key);
		if (state_key != DAXFS_BUCKET_MAKE(key))
			continue;
		if (daxfs_cas64(&b->value, DAXFS_REF_NONE, ref))
			return -EEXIST;
		return 0;
	}
	return -ENOSPC;
}

static void *pool_alloc(struct daxfs_info *info, size_t size)
{
	__le64 *head = &info->super->pool_alloc;
	u64 old, cur = daxfs_load64(head);

	size = ALIGN(size, 8);
	do {
		old = cur;
		if (old > info->pool_size || size > info->pool_size - old) {
			pr_warn_ratelimited("daxfs: no room for more names and inodes, see -i of mkdaxfs\n");
			return NULL;
		}
		cur = daxfs_cas64(head, old, old + size);
	} while (cur != old);
	return info->pool + old;
}

struct daxfs_inode_entry *daxfs_tree_inode(struct daxfs_info *info, u64 ino)
{
	u64 ref = hash_lookup(info, DAXFS_KEY_MAKE(DAXFS_KEY_INODE, ino));

	return ref ? pool_entry(info, ref, DAXFS_KEY_INODE) : NULL;
}

static bool dirent_matches(const struct daxfs_dirent_entry *de, u64 dir,
			   const char *name, u32 len)
{
	return le64_to_cpu(de->parent_ino) == dir &&
	       le32_to_cpu(de->name_len) == len &&
	       !memcmp(de->name, name, len);
}

/* Look up a name, deleted or not */
struct daxfs_dirent_entry *daxfs_tree_lookup(struct daxfs_info *info, u64 dir,
					     const char *name, u32 len)
{
	u64 ref = hash_lookup(info, daxfs_dirent_key(dir, name, len));
	int limit = MAX_KEY_CHAIN;

	while (ref && limit--) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, ref);

		if (!de)
			break;
		if (dirent_matches(de, dir, name, len))
			return de;
		ref = daxfs_observe64(&de->next);
	}
	return NULL;
}

static int dirent_insert(struct daxfs_info *info, u64 key, u64 ref)
{
	int ret = hash_insert(info, key, ref);
	int limit = MAX_KEY_CHAIN;
	u64 pos;

	if (ret != -EEXIST)
		return ret;

	/* Another name has the same key */
	pos = hash_lookup(info, key);
	while (limit--) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, pos);

		if (!de)
			break;
		pos = daxfs_cas64(&de->next, DAXFS_REF_NONE, ref);
		if (!pos)
			return 0;
	}
	return -EIO;
}

/*
 * Look up a name in @dir, which must be locked. A name that was never used
 * gets an entry without a child.
 */
struct daxfs_dirent_entry *daxfs_tree_get_name(struct daxfs_info *info,
					       struct daxfs_inode_entry *dir,
					       const struct qstr *name)
{
	u64 dir_ino = le64_to_cpu(dir->ino);
	struct daxfs_dirent_entry *de;
	int ret;

	de = daxfs_tree_lookup(info, dir_ino, name->name, name->len);
	if (de)
		return de;

	de = pool_alloc(info, sizeof(*de));
	if (!de)
		return ERR_PTR(-ENOSPC);

	memset(de, 0, sizeof(*de));
	de->type = cpu_to_le32(DAXFS_KEY_DIRENT);
	de->name_len = cpu_to_le32(name->len);
	de->parent_ino = cpu_to_le64(dir_ino);
	memcpy(de->name, name->name, name->len);

	/*
	 * The list goes first. If this kernel dies in between, the directory
	 * has an entry that never gets a child, and not a file that is never
	 * listed.
	 */
	de->dir_next = dir->children;
	daxfs_publish64(&dir->children, daxfs_pool_ref(info, de));

	ret = dirent_insert(info, daxfs_dirent_key(dir_ino, name->name,
						   name->len),
			    daxfs_pool_ref(info, de));
	return ret ? ERR_PTR(ret) : de;
}

static struct daxfs_inode_entry *pop_free_inode(struct daxfs_info *info)
{
	__le64 *head = &info->super->free_inode;
	u64 old, new, cur = daxfs_observe64(head);
	struct daxfs_inode_entry *entry;

	do {
		old = cur;
		if (!(old & DAXFS_FREE_REF_MASK))
			return NULL;
		entry = pool_entry(info, old & DAXFS_FREE_REF_MASK,
				   DAXFS_KEY_INODE);
		if (!entry)
			return NULL;
		new = (old & ~DAXFS_FREE_REF_MASK) +
		      DAXFS_FREE_REF_MASK + 1 +
		      (daxfs_load64(&entry->next_free) & DAXFS_FREE_REF_MASK);
		cur = daxfs_cas64(head, old, new);
	} while (cur != old);
	return entry;
}

/* Returns an inode without a name, which the caller has locked */
struct daxfs_inode_entry *daxfs_tree_alloc_inode(struct daxfs_info *info)
{
	struct daxfs_inode_entry *entry = pop_free_inode(info);
	u32 max_inodes = le32_to_cpu(info->super->max_inodes);
	u64 ino;
	int ret;

	if (entry) {
		daxfs_store64(&entry->lock, info->id);
		smp_mb();
		daxfs_store32(&entry->flags, 0);
		return entry;
	}

	/* Names could never get the space back */
	if (daxfs_load64(&info->super->next_ino) > max_inodes)
		return ERR_PTR(-ENOSPC);
	ino = daxfs_add64(&info->super->next_ino, 1) - 1;
	if (ino > max_inodes)
		return ERR_PTR(-ENOSPC);
	entry = pool_alloc(info, sizeof(*entry));
	if (!entry)
		return ERR_PTR(-ENOSPC);

	memset(entry, 0, sizeof(*entry));
	entry->type = cpu_to_le32(DAXFS_KEY_INODE);
	entry->ino = cpu_to_le64(ino);
	entry->lock = cpu_to_le64(info->id);

	ret = hash_insert(info, DAXFS_KEY_MAKE(DAXFS_KEY_INODE, ino),
			  daxfs_pool_ref(info, entry));
	return ret ? ERR_PTR(ret) : entry;
}

/* Nobody can have @entry in use, and the host and the cache nothing of it */
void daxfs_tree_free_inode(struct daxfs_info *info,
			   struct daxfs_inode_entry *entry)
{
	__le64 *head = &info->super->free_inode;
	u64 ref = daxfs_pool_ref(info, entry);
	u64 old, cur;

	daxfs_store32(&entry->gen, (le32_to_cpu(entry->gen) + 1) &
				   DAXFS_GEN_MASK);
	entry->size = 0;
	entry->name = 0;
	entry->next_name = 0;
	entry->host_ino = 0;
	entry->host_valid = 0;
	entry->clean = entry->change;
	daxfs_store32(&entry->flags, DAXFS_INODE_FREE);

	cur = daxfs_load64(head);
	do {
		old = cur;
		daxfs_store64(&entry->next_free, old & DAXFS_FREE_REF_MASK);
		cur = daxfs_cas64(head, old, ((old & ~DAXFS_FREE_REF_MASK) +
					      DAXFS_FREE_REF_MASK + 1) | ref);
	} while (cur != old);
}

int daxfs_tree_set_link(struct daxfs_info *info,
			struct daxfs_inode_entry *entry, const char *target,
			size_t len)
{
	char *buf;

	if (len >= PATH_MAX)
		return -ENAMETOOLONG;
	if (le64_to_cpu(entry->link_cap) <= len) {
		size_t cap = ALIGN(len + 1, 64);

		buf = pool_alloc(info, cap);
		if (!buf)
			return -ENOSPC;
		entry->link = cpu_to_le64(daxfs_pool_ref(info, buf));
		entry->link_cap = cpu_to_le64(cap);
	}
	buf = daxfs_pool_ptr(info, le64_to_cpu(entry->link),
			     le64_to_cpu(entry->link_cap));
	if (!buf)
		return -EIO;
	memcpy(buf, target, len);
	memset(buf + len, 0, le64_to_cpu(entry->link_cap) - len);
	entry->size = cpu_to_le64(len);
	return 0;
}

const char *daxfs_tree_get_link(struct daxfs_info *info,
				struct daxfs_inode_entry *entry)
{
	u64 size = le64_to_cpu(entry->size);
	char *target;

	if (size >= PATH_MAX)
		return NULL;
	target = daxfs_pool_ptr(info, le64_to_cpu(entry->link), size + 1);
	return target && !target[size] ? target : NULL;
}

/* Call with a zeroed @iter to get the first one. Inodes never share a key. */
struct daxfs_inode_entry *daxfs_tree_next_inode(struct daxfs_info *info,
						struct daxfs_tree_iter *iter)
{
	while (iter->bucket <= info->bucket_mask) {
		struct daxfs_bucket *b = &info->buckets[iter->bucket++];
		u64 key = DAXFS_BUCKET_KEY(daxfs_load64(&b->state_key));
		struct daxfs_inode_entry *entry;
		u64 ref;

		if (!(iter->bucket % 4096))
			cond_resched();
		if (DAXFS_KEY_TYPE(key) != DAXFS_KEY_INODE)
			continue;
		ref = daxfs_observe64(&b->value);
		entry = ref ? pool_entry(info, ref, DAXFS_KEY_INODE) : NULL;
		if (entry)
			return entry;
	}
	return NULL;
}

struct daxfs_dirent_entry *daxfs_tree_next_dirent(struct daxfs_info *info,
						  struct daxfs_tree_iter *iter)
{
	for (;;) {
		struct daxfs_dirent_entry *de;
		struct daxfs_bucket *b;
		u64 key;

		if (iter->next && iter->chained++ < MAX_KEY_CHAIN) {
			de = daxfs_tree_dirent_ref(info, iter->next);
			iter->next = de ? daxfs_observe64(&de->next) : 0;
			if (de)
				return de;
		}

		if (iter->bucket > info->bucket_mask)
			return NULL;
		b = &info->buckets[iter->bucket++];
		if (!(iter->bucket % 4096))
			cond_resched();
		key = DAXFS_BUCKET_KEY(daxfs_load64(&b->state_key));
		iter->next = DAXFS_KEY_TYPE(key) == DAXFS_KEY_DIRENT ?
				daxfs_observe64(&b->value) : 0;
		iter->chained = 0;
	}
}

/*
 * Returns the entry after @ref in the list of a directory. Names are added to
 * the head with the directory locked, from a pool that only grows, so each
 * entry is at a lower offset than the one before. Anything else is corrupt,
 * and could go in circles.
 */
static u64 next_in_dir(const struct daxfs_dirent_entry *de, u64 ref)
{
	u64 next = daxfs_observe64(&de->dir_next);

	return next < ref ? next : U64_MAX;
}

/* @dir must be locked for the answer to last */
bool daxfs_tree_dir_empty(struct daxfs_info *info,
			  struct daxfs_inode_entry *dir)
{
	u64 ref = daxfs_observe64(&dir->children);

	while (ref) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, ref);

		if (!de || daxfs_load64(&de->child))
			return false;
		ref = next_in_dir(de, ref);
		cond_resched();
	}
	return true;
}

/*
 * Positions 0 and 1 are . and .., 2 is the head of the list, and 3 + the pool
 * offset of an entry is right after it. Entries never leave the list, and new
 * ones only go to its head, so a scan can always pick up where it was.
 */
int daxfs_tree_iterate(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		       struct dir_context *ctx)
{
	u64 ref = daxfs_observe64(&dir->children);
	bool found = ctx->pos <= 2;

	while (ref) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, ref);
		loff_t pos = 3 + DAXFS_REF_OFF(ref);
		u64 child;

		if (!de)
			return -EIO;
		if (!found) {
			/* The position may come from lseek(), so look for it */
			found = ctx->pos == pos;
			ref = next_in_dir(de, ref);
			continue;
		}

		child = daxfs_load64(&de->child);
		if (child && !dir_emit(ctx, de->name, le32_to_cpu(de->name_len),
				       DAXFS_CHILD_INO(child),
				       fs_umode_to_dtype(DAXFS_CHILD_MODE(child))))
			return 0;
		ctx->pos = pos;
		ref = next_in_dir(de, ref);
	}
	return 0;
}
