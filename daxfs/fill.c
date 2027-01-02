// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs storage: the thread that reads the pages that are asked for
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/pagemap.h>
#include "host.h"

static void close_files(struct daxfs_host *host)
{
	int i;

	for (i = 0; i < OPEN_FILES; i++) {
		if (host->open[i].file)
			fput(host->open[i].file);
		host->open[i].file = NULL;
	}
}

static struct file *get_open_file(struct daxfs_info *info,
				  struct daxfs_inode_entry *entry, char *buf)
{
	struct daxfs_host *host = info->host;
	u64 child = daxfs_entry_child(entry);
	int i = le64_to_cpu(entry->ino) % OPEN_FILES;
	struct file *file = host->open[i].file;

	if (file && host->open[i].child == child)
		return file;
	if (file)
		fput(file);
	host->open[i].file = NULL;

	file = open_host_file(info, entry, O_RDONLY, buf);
	if (!IS_ERR(file)) {
		host->open[i].file = file;
		host->open[i].child = child;
	}
	return file;
}

static int read_page(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		     u64 pgoff, void *data, char *buf)
{
	struct file *file = get_open_file(info, entry, buf);
	loff_t pos = (loff_t)pgoff << PAGE_SHIFT;
	size_t done = 0;

	if (IS_ERR(file))
		return PTR_ERR(file);
	while (done < PAGE_SIZE) {
		ssize_t n = kernel_read(file, data + done, PAGE_SIZE - done,
					&pos);

		if (n < 0)
			return n;
		if (!n)
			break;
		done += n;
	}
	memset(data + done, 0, PAGE_SIZE - done);

	/* One copy is enough */
	invalidate_mapping_pages(file->f_mapping, pgoff, pgoff);
	return 0;
}

static void fill_slot(struct daxfs_info *info, u64 slot, char *buf)
{
	struct daxfs_slot *s = daxfs_cache_slot(info, slot);
	u64 filling = DAXFS_SLOT_FILLING | DAXFS_SLOT_OWNER(info->idx);
	void *data = daxfs_cache_data(info, slot);
	struct daxfs_inode_entry *entry;
	u64 state, tag, start, valid;
	int ret = -EIO;

	do {
		state = daxfs_load64(&s->state);
		if (DAXFS_SLOT_STATE(state) != DAXFS_SLOT_PENDING)
			return;
	} while (daxfs_cas64(&s->state, state, filling) != state);

	tag = daxfs_load64(&s->tag);
	start = DAXFS_TAG_PGOFF(tag) << PAGE_SHIFT;
	entry = daxfs_tree_inode(info, DAXFS_TAG_INO(tag));
	for (;;) {
		/*
		 * Before the read: the flush raises it after it has cleared the
		 * rest of the host file, which the read may still have seen.
		 */
		valid = entry ? daxfs_observe64(&entry->host_valid) : 0;
		smp_rmb();
		if (entry)
			ret = read_page(info, entry, DAXFS_TAG_PGOFF(tag), data,
					buf);
		if (!entry ||
		    (ret && start < daxfs_load64(&entry->host_valid))) {
			pr_err_ratelimited("daxfs: cannot read page %llu of inode %llu: %d\n",
					   DAXFS_TAG_PGOFF(tag),
					   DAXFS_TAG_INO(tag), ret);
			daxfs_change64(&s->state, ~0ULL, DAXFS_SLOT_FAILED);
			return;
		}

		valid = min(valid, daxfs_load64(&entry->host_valid));
		if (valid < start + PAGE_SIZE) {
			u32 from = valid > start ? valid - start : 0;

			memset(data + from, 0, PAGE_SIZE - from);
		}
		if (daxfs_cas64(&s->state, filling, DAXFS_SLOT_VALID) ==
		    filling)
			return;
		/* The file was truncated, so what was read may be gone */
		daxfs_change64(&s->state, DAXFS_SLOT_REDO, 0);
	}
}

static bool fill_requested(struct daxfs_info *info, char *buf)
{
	u64 i, words = DIV_ROUND_UP(daxfs_slot_count(info), 64);
	bool found = false;
	int idx;

	for (i = 0; i < words; i++) {
		u64 bits;

		if (!daxfs_load64(&info->fill[i]))
			continue;
		bits = daxfs_change64(&info->fill[i], ~0ULL, 0);
		while (bits) {
			idx = srcu_read_lock(&info->srcu);
			fill_slot(info, i * 64 + __ffs64(bits), buf);
			srcu_read_unlock(&info->srcu, idx);
			bits &= bits - 1;
		}
		found = true;
		cond_resched();
	}
	return found;
}

static bool local_fill_requested(struct daxfs_info *info)
{
	u64 i, words = DIV_ROUND_UP(daxfs_slot_count(info), 64);

	for (i = 0; i < words; i++)
		if (daxfs_load64(&info->fill[i]))
			return true;
	return false;
}

int daxfs_run_fill(void *arg)
{
	struct daxfs_info *info = arg;
	unsigned long last = jiffies;
	char *buf = __getname();

	if (!buf)
		pr_err("daxfs: no memory for the fill thread\n");

	while (!kthread_should_stop()) {
		if (buf && !daxfs_fenced(info) && fill_requested(info, buf)) {
			last = jiffies;
			continue;
		}
		if (time_after(jiffies, last + HZ))
			close_files(info->host);

		/* Kernels other than this one cannot wake the thread */
		if (time_before(jiffies, last + HZ / 10))
			usleep_range(20, 50);
		else
			wait_event_interruptible_timeout(info->fill_wait,
					kthread_should_stop() ||
					local_fill_requested(info), 1);
	}

	close_files(info->host);
	if (buf)
		__putname(buf);
	return 0;
}
