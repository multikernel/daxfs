// SPDX-License-Identifier: GPL-2.0
/*
 * Stop the flush before and after each change to the host, to look at what a
 * crash would leave behind. Only for "make CRASH_TEST=1", where the linker has
 * all calls to these functions go through the wrappers here.
 */
#include <linux/delay.h>
#include <linux/module.h>
#include <linux/sched.h>

#include "../daxfs/host.h"

/* Stop after this many steps, until this is set again. 0 and less do not. */
static int flush_steps;
module_param(flush_steps, int, 0644);

static void step(void)
{
	int steps = READ_ONCE(flush_steps);

	/* A mount also calls some of these */
	if (steps <= 0 || !(current->flags & PF_KTHREAD))
		return;
	WRITE_ONCE(flush_steps, steps - 1);
	while (!READ_ONCE(flush_steps))
		msleep(1);
}

#define WRAP(name, params, args)		\
	int __real_##name params;		\
	int __wrap_##name params;		\
	int __wrap_##name params		\
	{					\
		int ret;			\
						\
		step();				\
		ret = __real_##name args;	\
		step();				\
		return ret;			\
	}

WRAP(host_make, (struct daxfs_host *host, char *path, const char *target,
		 u64 *ino), (host, path, target, ino))
WRAP(host_remove, (struct daxfs_host *host, char *path), (host, path))
WRAP(host_rename, (struct daxfs_host *host, char *from, char *to),
     (host, from, to))
WRAP(host_link, (struct daxfs_host *host, struct file *file, char *path),
     (host, file, path))
WRAP(vfs_fsync, (struct file *file, int datasync), (file, datasync))
