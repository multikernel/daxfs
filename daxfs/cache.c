// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs page cache: the one copy of file data that all kernels share
 *
 * Whoever uses a page pins its slot first and then checks that the slot still
 * has the page. Whoever evicts a page first takes the slot out of the VALID
 * state and then checks for pins. So one of them sees the other.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/delay.h>
#include <linux/math64.h>
#include <linux/sched/signal.h>
#include "daxfs.h"

#define READAHEAD_PAGES		32
#define MAKE_ROOM_TRIES		2000	/* About 2 seconds */

struct daxfs_slot *daxfs_cache_slot(struct daxfs_info *info, u64 slot)
{
	return &info->sets[slot / DAXFS_SET_SLOTS].slots[slot % DAXFS_SET_SLOTS];
}

/*
 * Pages of a file go to consecutive sets, which fills them evenly. Many files
 * have few pages and consecutive inode numbers. Multiplying by 2^32 divided by
 * the golden ratio keeps those apart, more evenly than a hash would.
 */
static u32 tag_set(struct daxfs_info *info, u64 tag)
{
	u32 start = (u32)DAXFS_TAG_INO(tag) * 0x9e3779b1U;
	u64 set = mul_u32_u32(start, info->set_count) >> 32;
	u32 rem;

	set += DAXFS_TAG_PGOFF(tag);
	if (set < info->set_count)
		return set;
	div_u64_rem(set, info->set_count, &rem);
	return rem;
}

static __le32 *slot_pins(struct daxfs_info *info, u64 slot)
{
	return &info->pins[slot * info->participant_count];
}

static void pin_slot(struct daxfs_info *info, u64 slot, bool write)
{
	daxfs_add32(slot_pins(info, slot) + info->idx,
		    write ? DAXFS_PIN_WRITE : DAXFS_PIN_READ);
}

void daxfs_cache_put(struct daxfs_info *info, u64 slot, bool write)
{
	/* Recovery has dropped the pins, and the entry may have a new owner */
	if (unlikely(daxfs_fenced(info)))
		return;
	daxfs_add32(slot_pins(info, slot) + info->idx,
		    -(write ? DAXFS_PIN_WRITE : DAXFS_PIN_READ));
}

static bool slot_pinned(struct daxfs_info *info, u64 slot)
{
	__le32 *pins = slot_pins(info, slot);
	u32 i;

	for (i = 0; i < info->participant_count; i++)
		if (daxfs_load32(&pins[i]))
			return true;
	return false;
}

bool daxfs_cache_has_writers(struct daxfs_info *info, u64 slot)
{
	__le32 *pins = slot_pins(info, slot);
	u32 i;

	for (i = 0; i < info->participant_count; i++)
		if (DAXFS_PIN_WRITERS(daxfs_load32(&pins[i])))
			return true;
	return false;
}

/* Call after the change to the page, and before dropping the write pin */
void daxfs_cache_dirty(struct daxfs_info *info, u64 slot)
{
	daxfs_change64(&daxfs_cache_slot(info, slot)->state, 0,
		       DAXFS_SLOT_DIRTY);
}

/* Change the state but not the flags, which others may set at any time */
static void slot_set_state(struct daxfs_slot *s, u64 state)
{
	daxfs_change64(&s->state, 0xf | DAXFS_SLOT_OWNER_MASK, state);
}

/* Returns the slot that has @tag in any state but free, or -1 */
static s64 find_slot(struct daxfs_info *info, u64 tag)
{
	u64 first = (u64)tag_set(info, tag) * DAXFS_SET_SLOTS;
	u64 slot;

	for (slot = first; slot < first + DAXFS_SET_SLOTS; slot++) {
		struct daxfs_slot *s = daxfs_cache_slot(info, slot);

		if (daxfs_load64(&s->tag) == tag &&
		    DAXFS_SLOT_STATE(daxfs_load64(&s->state)) != DAXFS_SLOT_FREE)
			return slot;
	}
	return -1;
}

/* Returns whether the slot, which must be pinned, has the page */
static bool slot_has_page(struct daxfs_slot *s, u64 tag)
{
	return DAXFS_SLOT_STATE(daxfs_observe64(&s->state)) ==
			DAXFS_SLOT_VALID && daxfs_observe64(&s->tag) == tag;
}

/* Have the storage participant fill a PENDING slot */
static void request_fill(struct daxfs_info *info, u64 slot)
{
	daxfs_change64(&info->fill[slot / 64], 0, BIT_ULL(slot % 64));
	if (info->host)
		wake_up(&info->fill_wait);
}

/* The set must be locked. On success the slot is FILLING, by this kernel. */
static bool take_slot(struct daxfs_info *info, u64 slot)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, slot);
	u64 evicting = DAXFS_SLOT_EVICTING | DAXFS_SLOT_OWNER(info->idx);
	u64 filling = DAXFS_SLOT_FILLING | DAXFS_SLOT_OWNER(info->idx);
	u64 state = daxfs_load64(&s->state);

	switch (DAXFS_SLOT_STATE(state)) {
	case DAXFS_SLOT_FREE:
	case DAXFS_SLOT_FAILED:
		return daxfs_cas64(&s->state, state, filling) == state;
	case DAXFS_SLOT_VALID:
		break;
	default:
		return false;
	}

	if ((state & (DAXFS_SLOT_DIRTY | DAXFS_SLOT_FLUSHING)) ||
	    slot_pinned(info, slot) ||
	    daxfs_cas64(&s->state, state, evicting) != state)
		return false;

	/* A writer that has let go of the page has set DIRTY before */
	if (!slot_pinned(info, slot) &&
	    daxfs_cas64(&s->state, evicting, filling) == evicting)
		return true;

	slot_set_state(s, DAXFS_SLOT_VALID);
	return false;
}

/*
 * Evict a page of a locked set with the clock algorithm: a page that was used
 * since the hand last came by gets another round. Returns -ENOSPC if all are
 * in use.
 */
static s64 evict_slot(struct daxfs_info *info, u64 set)
{
	u32 hand = le32_to_cpu(info->sets[set].hand) % DAXFS_SET_SLOTS;
	int i;

	for (i = 0; i < 3 * DAXFS_SET_SLOTS; i++) {
		u64 slot = set * DAXFS_SET_SLOTS + hand;
		struct daxfs_slot *s = daxfs_cache_slot(info, slot);

		hand = (hand + 1) % DAXFS_SET_SLOTS;
		/* Others may use the pages all the time, so not forever */
		if (i < 2 * DAXFS_SET_SLOTS &&
		    (daxfs_load64(&s->state) & DAXFS_SLOT_ACCESSED)) {
			daxfs_change64(&s->state, DAXFS_SLOT_ACCESSED, 0);
			continue;
		}
		if (take_slot(info, slot)) {
			info->sets[set].hand = cpu_to_le32(hand);
			return slot;
		}
	}
	return -ENOSPC;
}

/*
 * Find a slot for @tag and mark it FILLING. Returns -EAGAIN if the page has
 * turned up in the cache, or -ENOSPC if the whole set is in use.
 */
static s64 claim_slot(struct daxfs_info *info, u64 tag)
{
	u64 set = tag_set(info, tag), first = set * DAXFS_SET_SLOTS;
	s64 found, ret;
	u64 slot;

	ret = daxfs_lock(info, &info->sets[set].lock);
	if (ret)
		return ret;

	found = find_slot(info, tag);
	if (found >= 0) {
		u64 state = daxfs_load64(&daxfs_cache_slot(info, found)->state);

		ret = DAXFS_SLOT_STATE(state) == DAXFS_SLOT_FAILED &&
		      take_slot(info, found) ? found : -EAGAIN;
		goto out;
	}

	for (slot = first; slot < first + DAXFS_SET_SLOTS; slot++) {
		u64 state = daxfs_load64(&daxfs_cache_slot(info, slot)->state);

		if (DAXFS_SLOT_STATE(state) != DAXFS_SLOT_VALID &&
		    take_slot(info, slot)) {
			ret = slot;
			goto taken;
		}
	}
	ret = evict_slot(info, set);
	if (ret < 0)
		goto out;
taken:
	daxfs_publish64(&daxfs_cache_slot(info, ret)->tag, tag);
out:
	daxfs_unlock(info, &info->sets[set].lock);
	return ret;
}

/* Returns whether the storage participant is needed to fill a claimed slot */
static bool start_fill(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		       u64 slot, u64 pgoff)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, slot);

	if (pgoff << PAGE_SHIFT < daxfs_load64(&entry->host_valid)) {
		daxfs_change64(&s->state, ~0ULL, DAXFS_SLOT_PENDING);
		request_fill(info, slot);
		return true;
	}

	memset(daxfs_cache_data(info, slot), 0, PAGE_SIZE);
	daxfs_change64(&s->state, ~0ULL, DAXFS_SLOT_VALID);
	return false;
}

/* Programs read files from start to end, and the host reads ahead as well */
static void read_ahead(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		       u64 pgoff)
{
	u64 ino = le64_to_cpu(entry->ino);
	u64 end = min(daxfs_load64(&entry->size),
		      daxfs_load64(&entry->host_valid));
	int i;

	for (i = 0; i < READAHEAD_PAGES; i++, pgoff++) {
		s64 slot;

		if (pgoff << PAGE_SHIFT >= end)
			break;
		if (find_slot(info, DAXFS_TAG_MAKE(ino, pgoff)) >= 0)
			continue;
		slot = claim_slot(info, DAXFS_TAG_MAKE(ino, pgoff));
		if (slot == -EAGAIN)
			continue;
		if (slot < 0)
			break;
		start_fill(info, entry, slot, pgoff);
	}
}

/* Every slot for @tag is in use, so get one free */
static int make_room(struct daxfs_info *info, u64 tag, int *tries)
{
	u64 first = (u64)tag_set(info, tag) * DAXFS_SET_SLOTS;
	bool dropped = false, dirty = false;
	u64 slot;

	for (slot = first; slot < first + DAXFS_SET_SLOTS; slot++) {
		u64 state;

		if (DAXFS_PIN_READERS(daxfs_load32(slot_pins(info, slot) +
						   info->idx)) ||
		    DAXFS_PIN_WRITERS(daxfs_load32(slot_pins(info, slot) +
						   info->idx)))
			dropped |= daxfs_unmap_slot(info, slot);

		state = daxfs_load64(&daxfs_cache_slot(info, slot)->state);
		dirty |= state & (DAXFS_SLOT_DIRTY | DAXFS_SLOT_FLUSHING);
	}

	if (fatal_signal_pending(current))
		return -EINTR;
	if (dirty && daxfs_storage_alive(info))
		return daxfs_sync(info);
	if (dropped)
		return 0;
	usleep_range(500, 1000);
	if (!dirty && ++*tries > MAKE_ROOM_TRIES)
		return -ENOMEM;
	return 0;
}

/*
 * Get the page at @pgoff and pin it. Waits while the page is read from the
 * host, for as long as it takes to get a storage participant, unless the
 * caller is killed. Do not call this with an inode locked: the flush that may
 * be needed to make room takes inode locks as well.
 */
s64 daxfs_cache_get(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		    u64 pgoff, unsigned int flags)
{
	u64 tag = DAXFS_TAG_MAKE(le64_to_cpu(entry->ino), pgoff);
	bool write = flags & DAXFS_GET_WRITE;
	bool waited = false;
	unsigned int waits = 0;
	int tries = 0, ret;
	s64 slot;

	if (pgoff > DAXFS_MAX_PGOFF)
		return -EFBIG;

	for (;;) {
		struct daxfs_slot *s;
		u64 state;

		if (unlikely(daxfs_fenced(info) || READ_ONCE(info->stopping)))
			return -EIO;
		slot = find_slot(info, tag);
		if (slot < 0)
			goto claim;

		s = daxfs_cache_slot(info, slot);
		pin_slot(info, slot, write);
		if (unlikely(READ_ONCE(info->stopping))) {
			daxfs_cache_put(info, slot, write);
			return -EIO;
		}
		if (likely(slot_has_page(s, tag))) {
			if (!(daxfs_load64(&s->state) & DAXFS_SLOT_ACCESSED))
				daxfs_change64(&s->state, 0,
					       DAXFS_SLOT_ACCESSED);
			return slot;
		}
		daxfs_cache_put(info, slot, write);

		state = DAXFS_SLOT_STATE(daxfs_load64(&s->state));
		if (state == DAXFS_SLOT_FAILED) {
			if (waited)
				return -EIO;
			goto claim;
		}
		if (state == DAXFS_SLOT_PENDING)
			request_fill(info, slot);
		if (state == DAXFS_SLOT_PENDING ||
		    state == DAXFS_SLOT_FILLING) {
			waited = true;
			if (fatal_signal_pending(current))
				return -EINTR;
			if (waits++ < 20)
				usleep_range(20, 50);
			else
				usleep_range(500, 1000);
		} else {
			cpu_relax();
		}
		continue;
claim:
		slot = claim_slot(info, tag);
		if (slot == -EAGAIN)
			continue;
		if (slot == -ENOSPC) {
			if (flags & DAXFS_GET_NOWAIT)
				return -EAGAIN;
			ret = make_room(info, tag, &tries);
			if (ret)
				return ret;
			continue;
		}
		if (slot < 0)
			return slot;
		if (start_fill(info, entry, slot, pgoff)) {
			waited = true;
			if (!write)
				read_ahead(info, entry, pgoff + 1);
		}
	}
}

static void zero_slot(struct daxfs_info *info, u64 slot, u64 tag, u32 from,
		      u32 to)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, slot);

	for (;;) {
		u64 state;

		pin_slot(info, slot, false);
		if (slot_has_page(s, tag)) {
			memset(daxfs_cache_data(info, slot) + from, 0,
			       to - from);
			daxfs_cache_put(info, slot, false);
			return;
		}
		daxfs_cache_put(info, slot, false);

		state = daxfs_load64(&s->state);
		if (daxfs_load64(&s->tag) != tag)
			return;
		switch (DAXFS_SLOT_STATE(state)) {
		case DAXFS_SLOT_FREE:
		case DAXFS_SLOT_FAILED:
			return;
		case DAXFS_SLOT_PENDING:
		case DAXFS_SLOT_FILLING:
			/* Whoever fills it has to look at host_valid again */
			if (daxfs_cas64(&s->state, state,
					state | DAXFS_SLOT_REDO) == state)
				return;
		}
		cpu_relax();
	}
}

/*
 * Zero what the cache has of a file from @from to @to. Pages that are not
 * cached are not touched: host_valid keeps old data on the host from coming
 * back. The inode must be locked.
 */
void daxfs_cache_zero(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		      u64 from, u64 to)
{
	u64 ino = le64_to_cpu(entry->ino);
	u64 first = from >> PAGE_SHIFT, last = (to - 1) >> PAGE_SHIFT;
	u64 i, count;
	bool by_slot;

	if (from >= to)
		return;

	/* A sparse file can have far more pages than there are slots */
	by_slot = last - first >= daxfs_slot_count(info);
	count = by_slot ? daxfs_slot_count(info) : last - first + 1;

	for (i = 0; i < count; i++) {
		u64 tag, pgoff, start;
		s64 slot;

		if (!(i % 1024))
			cond_resched();
		if (by_slot) {
			slot = i;
			tag = daxfs_load64(&daxfs_cache_slot(info, i)->tag);
			pgoff = DAXFS_TAG_PGOFF(tag);
			if (DAXFS_TAG_INO(tag) != ino || pgoff < first ||
			    pgoff > last)
				continue;
		} else {
			pgoff = first + i;
			tag = DAXFS_TAG_MAKE(ino, pgoff);
			slot = find_slot(info, tag);
			if (slot < 0)
				continue;
		}
		start = pgoff << PAGE_SHIFT;
		zero_slot(info, slot, tag, from > start ? from - start : 0,
			  min_t(u64, to - start, PAGE_SIZE));
	}
}

/*
 * Forget a page of a deleted inode, before its number is used again. Returns
 * false if the page is still in use.
 */
bool daxfs_cache_drop(struct daxfs_info *info, u64 slot, u64 tag)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, slot);
	__le64 *lock = &info->sets[slot / DAXFS_SET_SLOTS].lock;
	bool dropped = true;

	if (daxfs_lock(info, lock))
		return false;
	if (daxfs_load64(&s->tag) == tag &&
	    DAXFS_SLOT_STATE(daxfs_load64(&s->state)) != DAXFS_SLOT_FREE) {
		daxfs_change64(&s->state, DAXFS_SLOT_DIRTY, 0);
		dropped = take_slot(info, slot);
		if (dropped) {
			daxfs_store64(&s->tag, 0);
			daxfs_change64(&s->state, ~0ULL, DAXFS_SLOT_FREE);
		}
	}
	daxfs_unlock(info, lock);
	return dropped;
}

/* Take back what the dead participant @id had of the cache */
void daxfs_cache_recover(struct daxfs_info *info, u64 id)
{
	u32 idx = DAXFS_ID_IDX(id);
	bool storage = daxfs_load64(&info->super->storage) == id;
	u64 slot;
	u32 i;

	for (slot = 0; slot < daxfs_slot_count(info); slot++) {
		struct daxfs_slot *s = daxfs_cache_slot(info, slot);
		__le32 *pins = slot_pins(info, slot) + idx;
		u64 state = daxfs_load64(&s->state);
		bool mine = (state & DAXFS_SLOT_OWNER_MASK) ==
			    DAXFS_SLOT_OWNER(idx);

		if (!(slot % 1024))
			cond_resched();

		if (mine && DAXFS_SLOT_STATE(state) == DAXFS_SLOT_FILLING)
			daxfs_change64(&s->state, ~0ULL, DAXFS_SLOT_FREE);
		if (mine && DAXFS_SLOT_STATE(state) == DAXFS_SLOT_EVICTING)
			slot_set_state(s, DAXFS_SLOT_VALID);
		if (storage && (state & DAXFS_SLOT_FLUSHING))
			daxfs_change64(&s->state, DAXFS_SLOT_FLUSHING,
				       DAXFS_SLOT_DIRTY);

		if (!daxfs_load32(pins))
			continue;
		state = DAXFS_SLOT_STATE(daxfs_load64(&s->state));
		if (DAXFS_PIN_WRITERS(daxfs_load32(pins)) &&
		    (state == DAXFS_SLOT_VALID || state == DAXFS_SLOT_EVICTING))
			daxfs_cache_dirty(info, slot);
		smp_mb();
		daxfs_store32(pins, 0);
	}

	for (i = 0; i < info->set_count; i++)
		daxfs_cas64(&info->sets[i].lock, id, 0);
}

/* Is this mount about to write to a page, or to the state of a slot? */
bool daxfs_cache_busy(struct daxfs_info *info)
{
	u64 owner = DAXFS_SLOT_OWNER(info->idx);
	u64 slot;
	u32 i;

	for (slot = 0; slot < daxfs_slot_count(info); slot++) {
		u64 state = daxfs_load64(&daxfs_cache_slot(info, slot)->state);

		if ((state & DAXFS_SLOT_OWNER_MASK) == owner ||
		    DAXFS_PIN_WRITERS(daxfs_load32(slot_pins(info, slot) +
						   info->idx)))
			return true;
		if (!(slot % 1024))
			cond_resched();
	}

	for (i = 0; i < info->set_count; i++)
		if (daxfs_load64(&info->sets[i].lock) == info->id)
			return true;
	return false;
}
