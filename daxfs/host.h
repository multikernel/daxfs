/* SPDX-License-Identifier: GPL-2.0 */
/*
 * daxfs storage, shared by host.c, host_vfs.c, fill.c and takeover.c
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */
#ifndef _DAXFS_HOST_H
#define _DAXFS_HOST_H

#include <linux/path.h>
#include <linux/rwsem.h>
#include "daxfs.h"

#define OPEN_FILES		16	/* Files the fill thread keeps open */

struct daxfs_host {
	struct path root;
	struct task_struct *fill_thread;
	struct task_struct *flush_thread;

	/*
	 * The flush thread holds it while a file leaves its path, until
	 * host_name says where it is now. The fill thread holds it from looking
	 * at host_name until it has the file open. This also keeps the names of
	 * the path from being used again, as they first have to leave the host.
	 */
	struct rw_semaphore names_lock;

	struct {
		struct file *file;
		u64 child;
	} open[OPEN_FILES];

	char *path, *path2;		/* Used by the flush thread */
	struct xarray dirs;		/* Directories it changed on the host */
};

/* host_vfs.c */
struct file *host_open(struct daxfs_host *host, const char *path, int flags);
struct file *host_create(struct daxfs_host *host, char *path);
u64 host_ino(const struct path *path);
u64 host_ino_at(struct daxfs_host *host, char *path, bool *is_dir);
int host_make(struct daxfs_host *host, char *path, const char *target,
	      u64 *ino);
int host_remove(struct daxfs_host *host, char *path);
int host_rename(struct daxfs_host *host, char *from, char *to);
int host_link(struct daxfs_host *host, struct file *file, char *path);
int host_setattr(const struct path *path, struct iattr *attr);
int host_truncate(struct file *file, loff_t size);

/* host.c */
char *host_path(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		u64 where, char *buf);
struct file *open_host_file(struct daxfs_info *info,
			    struct daxfs_inode_entry *entry, int flags,
			    char *buf);

/* fill.c */
int daxfs_run_fill(void *arg);

/* takeover.c */
int daxfs_take_over(struct daxfs_info *info);

#endif /* _DAXFS_HOST_H */
