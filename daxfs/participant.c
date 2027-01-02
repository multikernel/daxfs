// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs participants: the mounts that share a region, their locks, and
 * cleaning up after the ones that died
 *
 * A participant is dead once the administrator says so, or the recover mount
 * option, or itself when its kernel shuts down. A stopped heartbeat is not
 * enough, as the kernel may only be slow, and would go on to write to what it
 * thinks it has locked.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/fs.h>
#include <linux/delay.h>
#include <linux/sched/signal.h>
#include "daxfs.h"

#define HOUSEKEEPING_INTERVAL	(5 * HZ)
#define EPOCH_INTERVAL		HZ
#define BEAT_TIMEOUT		(30 * HZ)
#define KTHREAD_LOCK_TIMEOUT	(10 * HZ)
#define SHUTDOWN_TIMEOUT	(2 * HZ)

static void recover_dead(struct daxfs_info *info, u64 id);

static struct daxfs_participant *id_entry(struct daxfs_info *info, u64 id)
{
	u32 idx = DAXFS_ID_IDX(id);

	return idx < info->participant_count ?
			&info->super->participants[idx] : NULL;
}

static bool id_dead(struct daxfs_info *info, u64 id)
{
	struct daxfs_participant *p = id_entry(info, id);

	return p && daxfs_load64(&p->id) == (id | DAXFS_ID_DEAD);
}

/* Was this mount declared dead? Then others have cleaned up after it. */
bool daxfs_fenced(struct daxfs_info *info)
{
	return daxfs_load64(&info->super->participants[info->idx].id) !=
	       info->id;
}

bool daxfs_storage_alive(struct daxfs_info *info)
{
	u64 id = daxfs_load64(&info->super->storage);
	struct daxfs_participant *p = id ? id_entry(info, id) : NULL;

	return p && daxfs_load64(&p->id) == id;
}

/*
 * ============================================================================
 * Locks
 * ============================================================================
 *
 * Held for short, without waiting for data I/O or user memory. To hold more
 * than one inode, take them with daxfs_lock_inodes(), which sorts them.
 */

int daxfs_lock(struct daxfs_info *info, __le64 *lock)
{
	unsigned long timeout = jiffies + KTHREAD_LOCK_TIMEOUT;
	unsigned int spins = 0;
	u64 owner;

	/* Nobody would release it if this mount got stuck or went away */
	if (unlikely(daxfs_fenced(info)))
		return -EIO;

	while ((owner = daxfs_cas64(lock, 0, info->id))) {
		if (READ_ONCE(info->stopping))
			return -EIO;
		if (id_dead(info, owner)) {
			recover_dead(info, owner);
			continue;
		}
		if (spins++ < 100) {
			cpu_relax();
			continue;
		}
		if (fatal_signal_pending(current))
			return -EINTR;
		if ((current->flags & PF_KTHREAD) &&
		    time_after(jiffies, timeout))
			return -ETIMEDOUT;
		usleep_range(20, 100);
	}
	/* Either this sees that, or daxfs_shutdown() sees the lock */
	if (unlikely(READ_ONCE(info->stopping))) {
		daxfs_publish64(lock, 0);
		return -EIO;
	}
	return 0;
}

void daxfs_unlock(struct daxfs_info *info, __le64 *lock)
{
	WARN_ON_ONCE(daxfs_load64(lock) != info->id && !daxfs_fenced(info));
	daxfs_publish64(lock, 0);
}

/* @entries may contain NULL and duplicates, and is sorted on return */
int daxfs_lock_inodes(struct daxfs_info *info,
		      struct daxfs_inode_entry **entries, int count)
{
	int i, j, ret;

	for (i = 1; i < count; i++)
		for (j = i; j > 0 && entries[j] < entries[j - 1]; j--)
			swap(entries[j], entries[j - 1]);

	for (i = 0; i < count; i++) {
		if (!entries[i] || (i && entries[i] == entries[i - 1]))
			continue;
		ret = daxfs_lock(info, &entries[i]->lock);
		if (ret) {
			daxfs_unlock_inodes(info, entries, i);
			return ret;
		}
	}
	return 0;
}

void daxfs_unlock_inodes(struct daxfs_info *info,
			 struct daxfs_inode_entry **entries, int count)
{
	while (count--)
		if (entries[count] &&
		    (!count || entries[count] != entries[count - 1]))
			daxfs_unlock(info, &entries[count]->lock);
}

/*
 * ============================================================================
 * Recovery
 * ============================================================================
 *
 * Every step can be repeated, in case the one who recovers dies as well.
 */

static u32 count_names(struct daxfs_info *info, u64 child)
{
	struct daxfs_tree_iter iter = {};
	struct daxfs_dirent_entry *de;
	u32 count = 0;

	while ((de = daxfs_tree_next_dirent(info, &iter)))
		count += daxfs_load64(&de->child) == child;
	return count;
}

/* Finish what was going on with the names of @entry, then unlock it */
static void recover_locked_inode(struct daxfs_info *info,
				 struct daxfs_inode_entry *entry)
{
	u64 child = daxfs_entry_child(entry);
	u64 next = daxfs_load64(&entry->next_name);
	u32 nlink;

	if (next) {
		struct daxfs_dirent_entry *from, *to;

		to = daxfs_tree_dirent_ref(info, next);
		if (to && daxfs_load64(&to->child) == child) {
			from = daxfs_tree_dirent_ref(info,
						daxfs_load64(&entry->name));
			if (from && from != to)
				daxfs_cas64(&from->child, child,
					    DAXFS_CHILD_NONE);
			daxfs_publish64(&entry->name, next);
		}
		daxfs_publish64(&entry->next_name, DAXFS_REF_NONE);
	}

	if (le64_to_cpu(entry->ino) != DAXFS_ROOT_INO) {
		nlink = count_names(info, child);
		daxfs_store32(&entry->nlink, nlink);
		if (!nlink)
			daxfs_add64(&info->super->unlink_count, 1);
	}
	if (daxfs_entry_has_flag(entry, DAXFS_INODE_FREE))
		daxfs_add32(&entry->flags, -DAXFS_INODE_FREE);
	daxfs_entry_changed(entry);
	daxfs_publish64(&entry->lock, 0);
}

/* The caller holds recover_lock, or is the only one there */
static void recover_participant(struct daxfs_info *info, u64 id)
{
	u64 bit = BIT_ULL(DAXFS_ID_IDX(id));
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	int idx;

	daxfs_cache_recover(info, id);
	idx = srcu_read_lock(&info->srcu);

	while ((entry = daxfs_tree_next_inode(info, &iter))) {
		if (daxfs_load64(&entry->lock) == id)
			recover_locked_inode(info, entry);
		if (daxfs_load64(&entry->flock) & bit)
			daxfs_change64(&entry->flock, bit | DAXFS_FLOCK_EX, 0);
		if (daxfs_load64(&entry->users) & bit)
			daxfs_change64(&entry->users, bit, 0);
	}
	srcu_read_unlock(&info->srcu, idx);

	daxfs_cas64(&info->super->storage, id, 0);
	daxfs_publish64(&id_entry(info, id)->id, 0);
	pr_info("daxfs: recovered participant %u\n", DAXFS_ID_IDX(id));
}

static void recover_dead(struct daxfs_info *info, u64 id)
{
	__le64 *lock = &info->super->recover_lock;
	u64 owner;

	/* Not daxfs_lock(), which would recover a dead owner first */
	while ((owner = daxfs_cas64(lock, 0, info->id))) {
		if (id_dead(info, owner) &&
		    daxfs_cas64(lock, owner, info->id) == owner)
			break;
		usleep_range(100, 500);
	}

	if (!READ_ONCE(info->stopping) && id_dead(info, id))
		recover_participant(info, id);
	daxfs_unlock(info, lock);
}

int daxfs_declare_dead(struct daxfs_info *info, u64 id)
{
	struct daxfs_participant *p = id_entry(info, id);

	if (!p || !id || (id & DAXFS_ID_DEAD))
		return -EINVAL;
	if (id == info->id)
		return -EBUSY;
	if (daxfs_cas64(&p->id, id, id | DAXFS_ID_DEAD) != id)
		return -ESRCH;

	pr_info("daxfs: participant %u declared dead\n", DAXFS_ID_IDX(id));
	recover_dead(info, id);
	return 0;
}

/*
 * ============================================================================
 * Joining and leaving
 * ============================================================================
 */

/* Can no lookup of any participant see the names that are retired? */
bool daxfs_names_unseen(struct daxfs_info *info)
{
	u64 epoch = daxfs_load64(&info->super->name_epoch);
	u32 i;

	for (i = 0; i < info->participant_count; i++) {
		struct daxfs_participant *p = &info->super->participants[i];

		/* One that joins after this looks at a tree without them */
		if (daxfs_observe64(&p->id) &&
		    daxfs_observe64(&p->epoch) < epoch)
			return false;
	}
	return true;
}

/*
 * Report when the lookups that were there at the start of an epoch are over.
 * Does not wait for them, as readdir() can take long to copy to user memory.
 */
static void epoch_work(struct work_struct *work)
{
	struct daxfs_info *info = container_of(to_delayed_work(work),
					       struct daxfs_info, epoch_work);
	struct daxfs_participant *p = &info->super->participants[info->idx];
	u64 epoch = daxfs_observe64(&info->super->name_epoch);

	if (daxfs_fenced(info))
		return;
	if (info->epoch_wait &&
	    poll_state_synchronize_srcu(&info->srcu, info->srcu_cookie)) {
		daxfs_publish64(&p->epoch, info->epoch_wait);
		info->epoch_wait = 0;
	}
	if (!info->epoch_wait && daxfs_load64(&p->epoch) != epoch) {
		info->srcu_cookie = start_poll_synchronize_srcu(&info->srcu);
		info->epoch_wait = epoch;
	}
	schedule_delayed_work(&info->epoch_work,
			      info->epoch_wait ? HZ / 20 : EPOCH_INTERVAL);
}

static void housekeeping(struct work_struct *work)
{
	struct daxfs_info *info = container_of(to_delayed_work(work),
					       struct daxfs_info, housekeeping);
	u64 unlinks;
	u32 i;

	if (daxfs_fenced(info)) {
		pr_err("daxfs: this mount was declared dead, unmount it\n");
		return;
	}
	daxfs_add64(&info->super->participants[info->idx].beat, 1);

	for (i = 0; i < info->participant_count; i++) {
		struct daxfs_participant *p = &info->super->participants[i];
		u64 id = daxfs_load64(&p->id), beat = daxfs_load64(&p->beat);

		if (id & DAXFS_ID_DEAD) {
			recover_dead(info, id & ~DAXFS_ID_DEAD);
			continue;
		}
		if (id != info->peers[i].id || beat != info->peers[i].beat) {
			info->peers[i].id = id;
			info->peers[i].beat = beat;
			info->peers[i].since = jiffies;
			info->peers[i].warned = false;
		} else if (id && id != info->id && !info->peers[i].warned &&
			   time_after(jiffies, info->peers[i].since +
					       BEAT_TIMEOUT)) {
			pr_warn("daxfs: participant %u (id 0x%llx) does not respond, declare it dead if its kernel has stopped\n",
				i, id);
			info->peers[i].warned = true;
		}
	}

	unlinks = daxfs_load64(&info->super->unlink_count);
	if (unlinks != info->unlink_seen) {
		info->unlink_seen = unlinks;
		daxfs_prune_unlinked(info->sb);
	}

	schedule_delayed_work(&info->housekeeping, HOUSEKEEPING_INTERVAL);
}

/* Returns the index of the entry in the participant table that is now ours */
static int claim_entry(struct daxfs_info *info, u64 count)
{
	u32 i;

	for (i = 0; i < info->participant_count; i++)
		if (!daxfs_cas64(&info->super->participants[i].id, 0,
				 DAXFS_ID_MAKE(count, i)))
			return i;
	return -EBUSY;
}

int daxfs_join(struct daxfs_info *info, bool recover)
{
	u64 count = daxfs_add64(&info->super->id_count, 1);
	int idx;
	u32 i;

	if (recover) {
		daxfs_store64(&info->super->recover_lock, 0);
		for (i = 0; i < info->participant_count; i++) {
			u64 id = daxfs_load64(&info->super->participants[i].id);

			if (id)
				recover_participant(info, id & ~DAXFS_ID_DEAD);
		}
	}

	idx = claim_entry(info, count);
	if (idx < 0) {
		pr_err("daxfs: all %u participants are in use, see -n of mkdaxfs, or the recover option after a reboot\n",
		       info->participant_count);
		return idx;
	}
	info->idx = idx;
	info->id = DAXFS_ID_MAKE(count, idx);
	daxfs_publish64(&info->super->participants[idx].epoch,
			daxfs_observe64(&info->super->name_epoch));

	INIT_DELAYED_WORK(&info->housekeeping, housekeeping);
	INIT_DELAYED_WORK(&info->epoch_work, epoch_work);
	schedule_delayed_work(&info->housekeeping, 0);
	schedule_delayed_work(&info->epoch_work, EPOCH_INTERVAL);
	return 0;
}

/* Everything this mount had in use has been given back */
void daxfs_leave(struct daxfs_info *info)
{
	cancel_delayed_work_sync(&info->housekeeping);
	cancel_delayed_work_sync(&info->epoch_work);
	daxfs_cas64(&info->super->participants[info->idx].id, info->id, 0);
}

/* Is there still something that others could not take over at any time? */
static bool shutdown_busy(struct daxfs_info *info)
{
	struct daxfs_tree_iter iter = {};
	struct daxfs_inode_entry *entry;
	bool busy;
	int idx;

	if (daxfs_load64(&info->super->recover_lock) == info->id ||
	    daxfs_cache_busy(info))
		return true;

	idx = srcu_read_lock(&info->srcu);
	do {
		entry = daxfs_tree_next_inode(info, &iter);
		busy = entry && daxfs_load64(&entry->lock) == info->id;
	} while (entry && !busy);
	srcu_read_unlock(&info->srcu, idx);
	return busy;
}

/*
 * The kernel shuts down with the region mounted, as it is with a root
 * filesystem. Programs may still run, so first keep them from changing
 * anything, and then have the others clean up as if this kernel had crashed.
 */
void daxfs_shutdown(struct daxfs_info *info)
{
	unsigned long timeout = jiffies + SHUTDOWN_TIMEOUT;

	cancel_delayed_work_sync(&info->housekeeping);
	cancel_delayed_work_sync(&info->epoch_work);

	WRITE_ONCE(info->stopping, true);
	smp_mb();
	daxfs_unmap_all(info->sb);

	while (shutdown_busy(info)) {
		if (time_after(jiffies, timeout)) {
			pr_warn("daxfs: still in use, participant %u has to be declared dead\n",
				info->idx);
			return;
		}
		usleep_range(500, 1000);
	}
	daxfs_cas64(&info->super->participants[info->idx].id, info->id,
		    info->id | DAXFS_ID_DEAD);
	pr_info("daxfs: participant %u has left for the shutdown\n", info->idx);
}
