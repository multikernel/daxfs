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

/* In dir_next of a retired name that no inode refers to */
#define NAME_UNUSED	2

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

static struct daxfs_node *pool_node(struct daxfs_info *info, u64 ref)
{
	struct daxfs_node *node = daxfs_pool_ptr(info, ref, sizeof(*node));
	size_t size = 0;

	if (node && daxfs_load32(&node->type) == DAXFS_KEY_INODE)
		size = sizeof(struct daxfs_inode_entry);
	else if (node && daxfs_load32(&node->type) == DAXFS_KEY_DIRENT)
		size = sizeof(struct daxfs_dirent_entry);

	if (!size || !daxfs_pool_ptr(info, ref, size)) {
		pr_err_ratelimited("daxfs: reference 0x%llx to a bad entry\n",
				   ref);
		return NULL;
	}
	return node;
}

static void *pool_entry(struct daxfs_info *info, u64 ref, u32 type)
{
	struct daxfs_node *node = pool_node(info, ref);

	if (node && daxfs_load32(&node->type) != type) {
		pr_err_ratelimited("daxfs: reference 0x%llx to the wrong type\n",
				   ref);
		return NULL;
	}
	return node;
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

static struct daxfs_bucket *key_bucket(struct daxfs_info *info, u64 key)
{
	return &info->buckets[(u32)daxfs_hash(key) & info->bucket_mask];
}

/* Chains have no order, so this is what ends a corrupt one that is a circle */
static u64 max_chain(const struct daxfs_info *info)
{
	return info->pool_size / sizeof(struct daxfs_inode_entry);
}

static void hash_insert(struct daxfs_info *info, u64 key,
			struct daxfs_node *node)
{
	struct daxfs_bucket *b = key_bucket(info, key);
	u64 old, cur = daxfs_load64(&b->head);

	do {
		old = cur;
		daxfs_store64(&node->next, old);
		cur = daxfs_cas64(&b->head, old, daxfs_pool_ref(info, node));
	} while (cur != old);
}

/*
 * Only the flush thread removes, and others only insert at the head, so what
 * is behind the head stays as it is. Lookups that are at @node can go on.
 */
static void hash_remove(struct daxfs_info *info, u64 key,
			struct daxfs_node *node)
{
	struct daxfs_bucket *b = key_bucket(info, key);
	u64 ref = daxfs_pool_ref(info, node), limit = max_chain(info);
	u64 pos = daxfs_cas64(&b->head, ref, daxfs_load64(&node->next));

	if (pos == ref)
		return;
	while (pos && limit--) {
		struct daxfs_node *prev = pool_node(info, pos);

		if (!prev)
			return;
		pos = daxfs_observe64(&prev->next);
		if (pos == ref) {
			daxfs_publish64(&prev->next, daxfs_load64(&node->next));
			return;
		}
	}
}

/* Leaves at least @reserve bytes for others */
static void *pool_alloc(struct daxfs_info *info, size_t size, u64 reserve)
{
	__le64 *head = &info->super->pool_alloc;
	u64 old, cur = daxfs_load64(head);

	size = ALIGN(size, 8);
	do {
		old = cur;
		if (old > info->pool_size ||
		    size + reserve > info->pool_size - old)
			return NULL;
		cur = daxfs_cas64(head, old, old + size);
	} while (cur != old);
	return info->pool + old;
}

/* Inodes are never freed, so the result can be used for as long as needed */
struct daxfs_inode_entry *daxfs_tree_inode(struct daxfs_info *info, u64 ino)
{
	u64 key = DAXFS_KEY_MAKE(DAXFS_KEY_INODE, ino), limit = max_chain(info);
	struct daxfs_inode_entry *found = NULL;
	int idx = srcu_read_lock(&info->srcu);
	u64 ref = daxfs_observe64(&key_bucket(info, key)->head);

	while (ref && limit--) {
		struct daxfs_node *node = pool_node(info, ref);

		if (!node)
			break;
		if (daxfs_load32(&node->type) == DAXFS_KEY_INODE) {
			found = (struct daxfs_inode_entry *)node;
			if (le64_to_cpu(found->ino) == ino)
				break;
			found = NULL;
		}
		ref = daxfs_observe64(&node->next);
	}
	srcu_read_unlock(&info->srcu, idx);
	return found;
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
	u64 key = daxfs_dirent_key(dir, name, len), limit = max_chain(info);
	u64 ref = daxfs_observe64(&key_bucket(info, key)->head);

	while (ref && limit--) {
		struct daxfs_node *node = pool_node(info, ref);

		if (!node)
			break;
		if (daxfs_load32(&node->type) == DAXFS_KEY_DIRENT &&
		    dirent_matches((struct daxfs_dirent_entry *)node, dir, name,
				   len))
			return daxfs_tree_dirent_ref(info, ref);
		ref = daxfs_observe64(&node->next);
	}
	return NULL;
}

static __le64 *free_link(void *entry, u32 type)
{
	return type == DAXFS_KEY_INODE ?
		&((struct daxfs_inode_entry *)entry)->next_free :
		&((struct daxfs_dirent_entry *)entry)->next_free;
}

static void push_free(struct daxfs_info *info, __le64 *head, void *entry,
		      u32 type)
{
	u64 ref = daxfs_pool_ref(info, entry);
	u64 old, cur = daxfs_load64(head);

	do {
		old = cur;
		daxfs_store64(free_link(entry, type),
			      old & DAXFS_FREE_REF_MASK);
		cur = daxfs_cas64(head, old, ((old & ~DAXFS_FREE_REF_MASK) +
					      DAXFS_FREE_REF_MASK + 1) | ref);
	} while (cur != old);
}

static void *pop_free(struct daxfs_info *info, __le64 *head, u32 type)
{
	u64 old, new, cur = daxfs_observe64(head);
	void *entry;

	do {
		old = cur;
		if (!(old & DAXFS_FREE_REF_MASK))
			return NULL;
		entry = pool_entry(info, old & DAXFS_FREE_REF_MASK, type);
		if (!entry)
			return NULL;
		new = (old & ~DAXFS_FREE_REF_MASK) +
		      DAXFS_FREE_REF_MASK + 1 +
		      (daxfs_load64(free_link(entry, type)) &
		       DAXFS_FREE_REF_MASK);
		cur = daxfs_cas64(head, old, new);
	} while (cur != old);
	return entry;
}

static struct daxfs_dirent_entry *alloc_name(struct daxfs_info *info)
{
	struct daxfs_super *super = info->super;
	u64 max = le32_to_cpu(super->max_inodes);
	u64 inodes = max - min(daxfs_load64(&super->next_ino) - 1, max);
	struct daxfs_dirent_entry *de = NULL;

	/*
	 * New entries go to the head of their directory, while used ones have
	 * to be sorted in. But leave some of the pool for symlinks.
	 */
	if (daxfs_load64(&super->pool_alloc) > info->pool_size / 2)
		de = pop_free(info, &super->free_name, DAXFS_KEY_DIRENT);
	if (!de)
		de = pool_alloc(info, sizeof(*de),
				inodes * sizeof(struct daxfs_inode_entry));
	return de;
}

/* Add @de to the list of @dir, which is sorted, see next_in_dir() */
static int dir_insert(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		      struct daxfs_dirent_entry *de)
{
	u64 ref = daxfs_pool_ref(info, de), last = U64_MAX, cur;
	__le64 *link = &dir->children;

	while ((cur = daxfs_load64(link)) > ref) {
		struct daxfs_dirent_entry *prev;

		prev = cur < last ? daxfs_tree_dirent_ref(info, cur) : NULL;
		if (!prev)
			return -EIO;
		last = cur;
		link = &prev->dir_next;
		cond_resched();
	}
	de->dir_next = cpu_to_le64(cur);
	daxfs_publish64(link, ref);
	return 0;
}

/*
 * Look up a name in @dir, which must be locked. A name that is not there gets
 * an entry without a child. Returns -EAGAIN if there is no room, which
 * daxfs_wait_reclaim() may change.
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

	de = alloc_name(info);
	if (!de)
		return ERR_PTR(-EAGAIN);

	/* pop_free() of others may still look at type and next_free */
	daxfs_store32(&de->type, DAXFS_KEY_DIRENT);
	de->name_len = cpu_to_le32(name->len);
	de->parent_ino = cpu_to_le64(dir_ino);
	de->child = 0;
	de->host = 0;
	memset(de->name, 0, sizeof(de->name));
	memcpy(de->name, name->name, name->len);

	/*
	 * The list goes first. If this kernel dies in between, the directory
	 * has an entry that never gets a child, and not a file that is never
	 * listed.
	 */
	ret = dir_insert(info, dir, de);
	if (ret)
		return ERR_PTR(ret);
	hash_insert(info, daxfs_dirent_key(dir_ino, name->name, name->len),
		    (struct daxfs_node *)de);
	return de;
}

/* Returns an inode without a name, which the caller has locked */
struct daxfs_inode_entry *daxfs_tree_alloc_inode(struct daxfs_info *info)
{
	struct daxfs_inode_entry *entry = pop_free(info, &info->super->free_inode,
						   DAXFS_KEY_INODE);
	u32 max_inodes = le32_to_cpu(info->super->max_inodes);
	u64 ino;

	if (entry) {
		daxfs_store64(&entry->lock, info->id);
		smp_mb();
		daxfs_store32(&entry->flags, 0);
		return entry;
	}

	/* Names need the rest of the pool */
	if (daxfs_load64(&info->super->next_ino) > max_inodes)
		return ERR_PTR(-ENOSPC);
	ino = daxfs_add64(&info->super->next_ino, 1) - 1;
	if (ino > max_inodes)
		return ERR_PTR(-ENOSPC);
	entry = pool_alloc(info, sizeof(*entry), 0);
	if (!entry)
		return ERR_PTR(-ENOSPC);

	memset(entry, 0, sizeof(*entry));
	entry->type = cpu_to_le32(DAXFS_KEY_INODE);
	entry->ino = cpu_to_le64(ino);
	entry->lock = cpu_to_le64(info->id);

	hash_insert(info, DAXFS_KEY_MAKE(DAXFS_KEY_INODE, ino),
		    (struct daxfs_node *)entry);
	return entry;
}

/* Nobody can have @entry in use, and the host and the cache nothing of it */
void daxfs_tree_free_inode(struct daxfs_info *info,
			   struct daxfs_inode_entry *entry)
{
	daxfs_store32(&entry->gen, (le32_to_cpu(entry->gen) + 1) &
				   DAXFS_GEN_MASK);
	entry->size = 0;
	entry->name = 0;
	entry->next_name = 0;
	entry->host_ino = 0;
	entry->host_valid = 0;
	entry->clean = entry->change;
	daxfs_store32(&entry->flags, DAXFS_INODE_FREE);
	push_free(info, &info->super->free_inode, entry, DAXFS_KEY_INODE);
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

		buf = pool_alloc(info, cap, 0);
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

static struct daxfs_node *next_of_type(struct daxfs_info *info,
				       struct daxfs_tree_iter *iter, u32 type)
{
	for (;;) {
		struct daxfs_node *node;

		while (iter->next && iter->chained++ < max_chain(info)) {
			node = pool_node(info, iter->next);
			iter->next = node ? daxfs_observe64(&node->next) : 0;
			if (node && daxfs_load32(&node->type) == type)
				return node;
		}

		if (iter->bucket > info->bucket_mask)
			return NULL;
		if (!(iter->bucket % 4096))
			cond_resched();
		iter->next = daxfs_observe64(&info->buckets[iter->bucket++].head);
		iter->chained = 0;
	}
}

/* Call with a zeroed @iter to get the first one */
struct daxfs_inode_entry *daxfs_tree_next_inode(struct daxfs_info *info,
						struct daxfs_tree_iter *iter)
{
	return (void *)next_of_type(info, iter, DAXFS_KEY_INODE);
}

struct daxfs_dirent_entry *daxfs_tree_next_dirent(struct daxfs_info *info,
						  struct daxfs_tree_iter *iter)
{
	struct daxfs_node *node;

	while ((node = next_of_type(info, iter, DAXFS_KEY_DIRENT))) {
		struct daxfs_dirent_entry *de;

		de = daxfs_tree_dirent_ref(info, daxfs_pool_ref(info, node));
		if (de)
			return de;
	}
	return NULL;
}

/*
 * Returns the entry after @ref in the list of a directory. The list is sorted
 * by offset, highest first, so that a scan can pick up where it was even if
 * that entry is gone. Anything else is corrupt, and could go in circles.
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
 * offset of an entry is right after it.
 */
int daxfs_tree_iterate(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		       struct dir_context *ctx)
{
	u64 ref = daxfs_observe64(&dir->children);
	u64 after = ctx->pos > 2 ? ctx->pos - 3 : U64_MAX;

	while (ref) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, ref);
		u64 child;

		if (!de)
			return -EIO;
		child = daxfs_load64(&de->child);
		if (DAXFS_REF_OFF(ref) < after) {
			if (child &&
			    !dir_emit(ctx, de->name, le32_to_cpu(de->name_len),
				      DAXFS_CHILD_INO(child),
				      fs_umode_to_dtype(DAXFS_CHILD_MODE(child))))
				return 0;
			ctx->pos = 3 + DAXFS_REF_OFF(ref);
		}
		ref = next_in_dir(de, ref);
	}
	return 0;
}

/*
 * ============================================================================
 * Using deleted names again, by the flush thread
 * ============================================================================
 *
 * See daxfs_format.h for the steps.
 */

static bool name_deleted(const struct daxfs_dirent_entry *de)
{
	return !daxfs_load64(&de->child) && !daxfs_load64(&de->host);
}

static bool dir_has_deleted(struct daxfs_info *info,
			    struct daxfs_inode_entry *dir)
{
	u64 ref = daxfs_observe64(&dir->children);

	while (ref) {
		struct daxfs_dirent_entry *de = daxfs_tree_dirent_ref(info, ref);

		if (!de)
			return false;
		if (name_deleted(de))
			return true;
		ref = next_in_dir(de, ref);
		cond_resched();
	}
	return false;
}

/* Retire the deleted names of @dir. Returns the new end of the retired list. */
static __le64 *retire_names(struct daxfs_info *info,
			    struct daxfs_inode_entry *dir, __le64 *tail)
{
	__le64 *link = &dir->children;
	u64 ref, last = U64_MAX;
	unsigned int count = 0;

	if (daxfs_lock(info, &dir->lock))
		return tail;
	while ((ref = daxfs_load64(link))) {
		struct daxfs_dirent_entry *de;

		de = ref < last ? daxfs_tree_dirent_ref(info, ref) : NULL;
		if (!de)
			break;
		if (name_deleted(de)) {
			hash_remove(info,
				    daxfs_dirent_key(le64_to_cpu(de->parent_ino),
						     de->name,
						     le32_to_cpu(de->name_len)),
				    (struct daxfs_node *)de);
			daxfs_publish64(link, daxfs_load64(&de->dir_next));
			/*
			 * In the order of the directory, so that alloc_name()
			 * returns the lowest first, which are quick to sort in
			 */
			daxfs_store64(&de->next_free, 0);
			daxfs_publish64(tail, ref);
			tail = &de->next_free;
		} else {
			last = ref;
			link = &de->dir_next;
		}

		/* Nobody else removes entries, so @link stays in the list */
		if (!(++count % 1024)) {
			daxfs_unlock(info, &dir->lock);
			cond_resched();
			if (daxfs_lock(info, &dir->lock))
				return tail;
		}
	}
	daxfs_unlock(info, &dir->lock);
	return tail;
}

static void mark_used(struct daxfs_info *info, u64 ref)
{
	struct daxfs_dirent_entry *de;

	/* host_name can also be DAXFS_HOST_STAGED */
	de = ref & 1 ? daxfs_tree_dirent_ref(info, ref) : NULL;
	if (de && daxfs_load64(&de->dir_next) == NAME_UNUSED)
		daxfs_store64(&de->dir_next, 0);
}

/* An open file that is deleted, for example, still refers to its last name */
static void free_retired(struct daxfs_info *info)
{
	__le64 *head = &info->super->retired, *link;
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *de;
	u64 ref;

	for (link = head; (ref = daxfs_load64(link)); link = &de->next_free) {
		de = daxfs_tree_dirent_ref(info, ref);
		if (!de)
			return;
		daxfs_store64(&de->dir_next, NAME_UNUSED);
		cond_resched();
	}

	while ((entry = daxfs_tree_next_inode(info, &iter))) {
		/* In this order, as a rename goes from next_name to name */
		mark_used(info, daxfs_observe64(&entry->next_name));
		mark_used(info, daxfs_observe64(&entry->name));
		mark_used(info, daxfs_load64(&entry->host_name));
	}

	link = head;
	while ((ref = daxfs_load64(link))) {
		de = daxfs_tree_dirent_ref(info, ref);
		if (!de)
			return;
		if (daxfs_load64(&de->dir_next) == NAME_UNUSED) {
			daxfs_publish64(link, daxfs_load64(&de->next_free));
			push_free(info, &info->super->free_name, de,
				  DAXFS_KEY_DIRENT);
		} else {
			link = &de->next_free;
		}
		cond_resched();
	}
}

void daxfs_tree_reclaim_names(struct daxfs_info *info)
{
	__le64 *head = &info->super->retired, *tail = head, *end;
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *de;
	u64 ref;

	if (daxfs_load64(head)) {
		/* More names now would make the ones there wait for longer */
		if (!daxfs_names_unseen(info))
			return;
		free_retired(info);
	}

	while ((ref = daxfs_load64(tail))) {
		de = daxfs_tree_dirent_ref(info, ref);
		if (!de)
			return;
		tail = &de->next_free;
	}
	end = tail;
	while ((entry = daxfs_tree_next_inode(info, &iter)))
		if (dir_has_deleted(info, entry))
			tail = retire_names(info, entry, tail);
	if (tail != end)
		daxfs_add64(&info->super->name_epoch, 1);
}
