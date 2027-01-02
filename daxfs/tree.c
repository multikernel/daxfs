// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs tree: the inodes and names in shared memory
 *
 * Lookups take no locks. A name is added with its directory locked, and what
 * it points at changes with a single store.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include "daxfs.h"

/* In dir_next of a retired name that no inode refers to */
#define NAME_UNUSED	U64_MAX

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

static struct daxfs_dirent_entry *name_at(struct daxfs_info *info, u64 nr)
{
	return nr && nr <= info->max_names ? &info->names[nr - 1] : NULL;
}

struct daxfs_dirent_entry *daxfs_tree_name(struct daxfs_info *info, u64 nr)
{
	struct daxfs_dirent_entry *de = name_at(info, nr);

	if (!de || !name_valid(de->name, le32_to_cpu(de->name_len))) {
		pr_err_ratelimited("daxfs: bad name %llu\n", nr);
		return NULL;
	}
	return de;
}

/*
 * Copy a name to @name, which has room for DAXFS_NAME_MAX bytes. Returns its
 * length, or 0 if it is not valid. This checks the copy, as a kernel that went
 * wrong can change the entry at any time.
 */
u32 daxfs_tree_copy_name(const struct daxfs_dirent_entry *de, char *name)
{
	u32 len = daxfs_load32(&de->name_len);

	if (len > DAXFS_NAME_MAX)
		return 0;
	memcpy(name, de->name, len);
	return name_valid(name, len) ? len : 0;
}

static __le64 *hash_head(struct daxfs_info *info, u64 hash)
{
	return &info->buckets[hash & info->bucket_mask].head;
}

static void hash_insert(struct daxfs_info *info, u64 hash,
			struct daxfs_dirent_entry *de)
{
	__le64 *head = hash_head(info, hash);
	u64 old, cur = daxfs_load64(head);

	do {
		old = cur;
		daxfs_store64(&de->next, old);
		cur = daxfs_cas64(head, old, daxfs_name_nr(info, de));
	} while (cur != old);
}

/*
 * Only the flush thread removes, and others only insert at the head, so what
 * is behind the head stays as it is. Lookups that are at @de can go on, until it
 * is used again.
 */
static void hash_remove(struct daxfs_info *info, u64 hash,
			struct daxfs_dirent_entry *de)
{
	__le64 *head = hash_head(info, hash);
	u64 nr = daxfs_name_nr(info, de), limit = info->max_names;
	u64 pos = daxfs_cas64(head, nr, daxfs_load64(&de->next));

	if (pos == nr)
		return;
	while (pos && limit--) {
		struct daxfs_dirent_entry *prev = name_at(info, pos);

		if (!prev)
			return;
		pos = daxfs_observe64(&prev->next);
		if (pos == nr) {
			daxfs_publish64(&prev->next, daxfs_load64(&de->next));
			return;
		}
	}
}

/* Inodes stay where they are, so the result can be used for as long as needed */
struct daxfs_inode_entry *daxfs_tree_inode(struct daxfs_info *info, u64 ino)
{
	struct daxfs_inode_entry *entry;

	if (!ino || ino > info->max_inodes)
		return NULL;
	entry = &info->inodes[ino - 1];
	return daxfs_observe64(&entry->ino) == ino ? entry : NULL;
}

static bool dirent_matches(const struct daxfs_dirent_entry *de, u64 dir,
			   const char *name, u32 len)
{
	return le64_to_cpu(de->parent_ino) == dir &&
	       le32_to_cpu(de->name_len) == len &&
	       !memcmp(de->name, name, len);
}

static struct daxfs_dirent_entry *find_name(struct daxfs_info *info, u64 dir,
					    const char *name, u32 len)
{
	u64 nr = daxfs_observe64(hash_head(info, daxfs_name_hash(dir, name, len)));
	u64 limit = info->max_names;	/* Ends a corrupt chain that is a circle */

	while (nr && limit--) {
		struct daxfs_dirent_entry *de = name_at(info, nr);

		if (!de) {
			pr_err_ratelimited("daxfs: bad name %llu\n", nr);
			break;
		}
		if (dirent_matches(de, dir, name, len))
			return de;
		nr = daxfs_observe64(&de->next);
	}
	return NULL;
}

/* Look up a name, deleted or not. Returns what it points at in @child. */
struct daxfs_dirent_entry *daxfs_tree_lookup(struct daxfs_info *info, u64 dir,
					     const char *name, u32 len,
					     u64 *child)
{
	struct daxfs_dirent_entry *de;
	u64 epoch;

	do {
		epoch = daxfs_names_begin(info);
		de = find_name(info, dir, name, len);
		*child = de ? daxfs_observe64(&de->child) : DAXFS_CHILD_NONE;
	} while (unlikely(daxfs_names_reused(info, epoch)));
	return de;
}

/* Put number @nr on a stack, where @link of its entry leads to the next one */
static void push_free(__le64 *head, u64 nr, __le64 *link)
{
	u64 old, cur = daxfs_load64(head);

	do {
		old = cur;
		daxfs_store64(link, old & DAXFS_FREE_MASK);
		cur = daxfs_cas64(head, old, ((old & ~DAXFS_FREE_MASK) +
					      DAXFS_FREE_MASK + 1) | nr);
	} while (cur != old);
}

static __le64 *inode_free_link(struct daxfs_info *info, u64 ino)
{
	struct daxfs_inode_entry *entry = daxfs_tree_inode(info, ino);

	return entry ? &entry->next_free : NULL;
}

static __le64 *name_free_link(struct daxfs_info *info, u64 nr)
{
	struct daxfs_dirent_entry *de = name_at(info, nr);

	return de ? &de->next_free : NULL;
}

/* Returns 0 if the stack is empty */
static u64 pop_free(struct daxfs_info *info, __le64 *head,
		    __le64 *(*free_link)(struct daxfs_info *info, u64 nr))
{
	u64 old, new, cur = daxfs_observe64(head);

	do {
		__le64 *link;

		old = cur;
		link = free_link(info, old & DAXFS_FREE_MASK);
		if (!link)
			return 0;
		new = ((old & ~DAXFS_FREE_MASK) + DAXFS_FREE_MASK + 1) |
		      (daxfs_load64(link) & DAXFS_FREE_MASK);
		cur = daxfs_cas64(head, old, new);
	} while (cur != old);
	return old & DAXFS_FREE_MASK;
}

/* Returns a number of up to @max that was never used, or 0 */
static u64 take_new(__le64 *next, u32 max)
{
	u64 nr;

	if (daxfs_load64(next) > max)
		return 0;
	nr = daxfs_add64(next, 1) - 1;
	return nr <= max ? nr : 0;
}

/* New ones go to the head of their directory, used ones have to be sorted in */
static struct daxfs_dirent_entry *alloc_name(struct daxfs_info *info)
{
	u64 nr = take_new(&info->super->next_name, info->max_names);

	if (!nr)
		nr = pop_free(info, &info->super->free_name, name_free_link);
	return name_at(info, nr);
}

/* Add @de to the list of @dir, which is sorted, see next_in_dir() */
static int dir_insert(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		      struct daxfs_dirent_entry *de)
{
	u64 ref = daxfs_name_nr(info, de), last = U64_MAX, cur;
	__le64 *link = &dir->children;

	while ((cur = daxfs_load64(link)) > ref) {
		struct daxfs_dirent_entry *prev;

		prev = cur < last ? daxfs_tree_name(info, cur) : NULL;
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
 * daxfs_reclaim() may change.
 */
struct daxfs_dirent_entry *daxfs_tree_get_name(struct daxfs_info *info,
					       struct daxfs_inode_entry *dir,
					       const struct qstr *name)
{
	u64 dir_ino = le64_to_cpu(dir->ino);
	struct daxfs_dirent_entry *de;
	u64 child;
	int ret;

	de = daxfs_tree_lookup(info, dir_ino, name->name, name->len, &child);
	if (de)
		return de;

	de = alloc_name(info);
	if (!de)
		return ERR_PTR(-EAGAIN);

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
	hash_insert(info, daxfs_name_hash(dir_ino, name->name, name->len), de);
	return de;
}

/* Returns an inode without a name, which the caller has locked */
struct daxfs_inode_entry *daxfs_tree_alloc_inode(struct daxfs_info *info)
{
	struct daxfs_inode_entry *entry;
	u64 ino = pop_free(info, &info->super->free_inode, inode_free_link);

	if (ino) {
		entry = daxfs_tree_inode(info, ino);
		daxfs_store64(&entry->lock, info->id);
		smp_mb();
		daxfs_store32(&entry->flags, 0);
		return entry;
	}

	ino = take_new(&info->super->next_ino, info->max_inodes);
	if (!ino)
		return ERR_PTR(-ENOSPC);
	entry = &info->inodes[ino - 1];
	entry->lock = cpu_to_le64(info->id);
	daxfs_publish64(&entry->ino, ino);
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
	push_free(&info->super->free_inode, le64_to_cpu(entry->ino),
		  &entry->next_free);
}

static char *link_target(struct daxfs_info *info,
			 const struct daxfs_inode_entry *entry)
{
	u64 off = le64_to_cpu(entry->link), cap = le64_to_cpu(entry->link_cap);

	return off <= info->link_size && cap <= info->link_size - off ?
		       info->links + off : NULL;
}

/* Get @entry room for a target of @cap bytes */
static int alloc_link(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      size_t cap)
{
	__le64 *head = &info->super->link_alloc;
	u64 old, cur = daxfs_load64(head);

	do {
		old = cur;
		if (old > info->link_size || cap > info->link_size - old)
			return -ENOSPC;
		cur = daxfs_cas64(head, old, old + cap);
	} while (cur != old);
	entry->link = cpu_to_le64(old);
	entry->link_cap = cpu_to_le64(cap);
	return 0;
}

int daxfs_tree_set_link(struct daxfs_info *info,
			struct daxfs_inode_entry *entry, const char *target,
			size_t len)
{
	char *buf;
	int ret;

	if (len >= PATH_MAX)
		return -ENAMETOOLONG;
	if (le64_to_cpu(entry->link_cap) <= len) {
		ret = alloc_link(info, entry, ALIGN(len + 1, 64));
		if (ret)
			return ret;
	}
	buf = link_target(info, entry);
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
	char *target = link_target(info, entry);

	if (!target || size >= PATH_MAX || size >= le64_to_cpu(entry->link_cap))
		return NULL;
	return target[size] ? NULL : target;
}

/* Call with @ino at 0 to get the first one */
struct daxfs_inode_entry *daxfs_tree_next_inode(struct daxfs_info *info,
						u64 *ino)
{
	u64 end = min_t(u64, daxfs_load64(&info->super->next_ino),
			(u64)info->max_inodes + 1);

	while (++*ino < end) {
		struct daxfs_inode_entry *entry = daxfs_tree_inode(info, *ino);

		if (!(*ino % 4096))
			cond_resched();
		if (entry)
			return entry;
	}
	return NULL;
}

/* The same for names. Those that are not in the tree have no child and no host. */
struct daxfs_dirent_entry *daxfs_tree_next_name(struct daxfs_info *info,
						u64 *nr)
{
	u64 end = min_t(u64, daxfs_load64(&info->super->next_name),
			(u64)info->max_names + 1);

	while (++*nr < end) {
		struct daxfs_dirent_entry *de = name_at(info, *nr);

		if (!(*nr % 4096))
			cond_resched();
		if (name_valid(de->name, le32_to_cpu(de->name_len)))
			return de;
	}
	return NULL;
}

/*
 * Returns the entry after @ref in the list of a directory. The list is sorted
 * by number, highest first, so that a scan can pick up where it was even if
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
		struct daxfs_dirent_entry *de = daxfs_tree_name(info, ref);

		if (!de || daxfs_load64(&de->child))
			return false;
		ref = next_in_dir(de, ref);
		cond_resched();
	}
	return true;
}

/*
 * Positions 0 and 1 are . and .., 2 is the head of the list, and 2 + the number
 * of an entry is right after it.
 */
int daxfs_tree_iterate(struct daxfs_info *info, struct daxfs_inode_entry *dir,
		       struct dir_context *ctx)
{
	char name[DAXFS_NAME_MAX + 1];
	u64 epoch, after, ref;

restart:
	epoch = daxfs_names_begin(info);
	after = ctx->pos > 2 ? ctx->pos - 2 : U64_MAX;
	ref = daxfs_observe64(&dir->children);

	while (ref) {
		struct daxfs_dirent_entry *de = name_at(info, ref);
		u64 child = 0, next = 0;
		u32 len = 0;

		/* A copy, as dir_emit() can wait for user memory */
		if (de) {
			child = daxfs_observe64(&de->child);
			next = next_in_dir(de, ref);
			len = daxfs_load32(&de->name_len);
			memcpy(name, de->name, sizeof(name));
		}
		if (daxfs_names_reused(info, epoch))
			goto restart;
		if (!name_valid(name, len)) {
			pr_err_ratelimited("daxfs: bad name %llu\n", ref);
			return -EIO;
		}

		if (ref < after) {
			if (child &&
			    !dir_emit(ctx, name, len, DAXFS_CHILD_INO(child),
				      fs_umode_to_dtype(DAXFS_CHILD_MODE(child))))
				return 0;
			ctx->pos = 2 + ref;
		}
		ref = next;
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
		struct daxfs_dirent_entry *de = daxfs_tree_name(info, ref);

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
	char name[DAXFS_NAME_MAX];
	u64 ref, last = U64_MAX;
	unsigned int count = 0;
	u32 len;

	if (daxfs_lock(info, &dir->lock))
		return tail;
	while ((ref = daxfs_load64(link))) {
		struct daxfs_dirent_entry *de;

		de = ref < last ? daxfs_tree_name(info, ref) : NULL;
		if (!de)
			break;
		if (name_deleted(de)) {
			len = daxfs_tree_copy_name(de, name);
			if (!len)
				break;
			hash_remove(info,
				    daxfs_name_hash(le64_to_cpu(de->parent_ino),
						    name, len),
				    de);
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

	de = daxfs_host_is_name(ref) ? daxfs_tree_name(info, ref) : NULL;
	if (de && daxfs_load64(&de->dir_next) == NAME_UNUSED)
		daxfs_store64(&de->dir_next, 0);
}

/* An open file that is deleted, for example, still refers to its last name */
static void free_retired(struct daxfs_info *info)
{
	__le64 *head = &info->super->retired, *link;
	u64 ino = 0;
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *de;
	u64 ref;

	for (link = head; (ref = daxfs_load64(link)); link = &de->next_free) {
		de = daxfs_tree_name(info, ref);
		if (!de)
			return;
		daxfs_store64(&de->dir_next, NAME_UNUSED);
		cond_resched();
	}

	while ((entry = daxfs_tree_next_inode(info, &ino))) {
		/* In this order, as a rename goes from next_name to name */
		mark_used(info, daxfs_observe64(&entry->next_name));
		mark_used(info, daxfs_observe64(&entry->name));
		mark_used(info, daxfs_load64(&entry->host_name));
	}

	link = head;
	while ((ref = daxfs_load64(link))) {
		de = daxfs_tree_name(info, ref);
		if (!de)
			return;
		if (daxfs_load64(&de->dir_next) == NAME_UNUSED) {
			daxfs_publish64(link, daxfs_load64(&de->next_free));
			push_free(&info->super->free_name, ref, &de->next_free);
		} else {
			link = &de->next_free;
		}
		cond_resched();
	}
}

void daxfs_tree_reclaim_names(struct daxfs_info *info)
{
	__le64 *head = &info->super->retired, *tail = head;
	struct daxfs_inode_entry *entry;
	struct daxfs_dirent_entry *de;
	u64 ino = 0, ref;

	while ((ref = daxfs_load64(tail))) {
		de = daxfs_tree_name(info, ref);
		if (!de)
			return;
		tail = &de->next_free;
	}
	while ((entry = daxfs_tree_next_inode(info, &ino)))
		if (dir_has_deleted(info, entry))
			tail = retire_names(info, entry, tail);
	if (!daxfs_load64(head))
		return;

	/* Lookups that are at one of them notice, see daxfs_names_reused() */
	daxfs_add64(&info->super->name_epoch, 1);
	free_retired(info);
}
