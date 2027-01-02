// SPDX-License-Identifier: GPL-2.0
/*
 * daxfs file operations
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */

#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/sched/signal.h>
#include <linux/splice.h>
#include <linux/uio.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
#include <linux/pfn_t.h>
#endif
#include "daxfs.h"

/* Written as one unit, so a log line does not get mixed up with another */
#define WRITE_PAGES	16

/*
 * Copies between the cache and userspace use _copy_to_iter() and
 * _copy_from_iter(), like drivers/dax/super.c, and never cross a page. Without
 * the underscore, hardened usercopy would look up the vmap area of the region,
 * which takes a spinlock and can be slow as the region is large.
 */

static ssize_t daxfs_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	loff_t pos = iocb->ki_pos;
	ssize_t err = 0;

	while (iov_iter_count(to)) {
		loff_t size = daxfs_load64(&entry->size);
		size_t len, copied;
		s64 slot;

		if (pos >= size)
			break;
		len = min_t(u64, PAGE_SIZE - offset_in_page(pos), size - pos);
		len = min(len, iov_iter_count(to));

		slot = daxfs_cache_get(info, entry, pos >> PAGE_SHIFT, 0);
		if (slot < 0) {
			err = slot;
			break;
		}
		copied = _copy_to_iter(daxfs_cache_data(info, slot) +
				       offset_in_page(pos), len, to);
		daxfs_cache_put(info, slot, false);
		pos += copied;
		if (copied != len) {
			err = -EFAULT;
			break;
		}
	}

	if (pos == iocb->ki_pos)
		return err;
	err = pos - iocb->ki_pos;
	iocb->ki_pos = pos;
	return err;
}

/* Returns how much of [pos, pos + len) is pinned in @slots, or an error */
static ssize_t pin_for_write(struct daxfs_info *info,
			     struct daxfs_inode_entry *entry, loff_t pos,
			     size_t len, s64 *slots)
{
	u64 pgoff = pos >> PAGE_SHIFT;
	size_t done = 0;
	int i = 0;

	while (done < len) {
		slots[i] = daxfs_cache_get(info, entry, pgoff + i,
					   DAXFS_GET_WRITE |
					   (i ? DAXFS_GET_NOWAIT : 0));
		if (slots[i] < 0)
			return i ? done : slots[i];
		i++;
		done = min(len, ((size_t)i << PAGE_SHIFT) -
				offset_in_page(pos));
	}
	return done;
}

/* Must not wait for the user's memory, as the inode may be locked */
static size_t copy_to_slots(struct daxfs_info *info, s64 *slots, loff_t pos,
			    size_t len, struct iov_iter *from)
{
	size_t done = 0;

	pagefault_disable();
	while (done < len) {
		u32 off = offset_in_page(pos + done);
		u32 page = (offset_in_page(pos) + done) >> PAGE_SHIFT;
		size_t chunk = min(len - done, PAGE_SIZE - off);
		size_t copied;

		copied = _copy_from_iter(daxfs_cache_data(info, slots[page]) +
					 off, chunk, from);
		done += copied;
		if (copied != chunk)
			break;
	}
	pagefault_enable();
	return done;
}

static void unpin_written(struct daxfs_info *info, s64 *slots, loff_t pos,
			  size_t len, size_t written)
{
	size_t done = 0;
	int i = 0;

	while (done < len) {
		if (done < written)
			daxfs_cache_dirty(info, slots[i]);
		daxfs_cache_put(info, slots[i], true);
		i++;
		done = ((size_t)i << PAGE_SHIFT) - offset_in_page(pos);
	}
}

/*
 * Write up to WRITE_PAGES pages. Inside the current size this takes no lock.
 * To extend the file, the pages are pinned first, then the inode is locked
 * to copy the data and raise the size.
 */
static ssize_t write_some(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	bool append = iocb->ki_flags & IOCB_APPEND;
	s64 slots[WRITE_PAGES];
	int tries = 0;

	for (;;) {
		loff_t size = daxfs_load64(&entry->size);
		loff_t pos = append ? size : iocb->ki_pos;
		size_t want, copied;
		ssize_t len;
		bool extend;
		int ret;

		if (pos >= inode->i_sb->s_maxbytes)
			return -EFBIG;
		want = min_t(size_t, iov_iter_count(from),
			     WRITE_PAGES * PAGE_SIZE - offset_in_page(pos));
		want = min_t(u64, want, inode->i_sb->s_maxbytes - pos);
		if (tries)	/* The pages do not stay, so ask for less */
			want = min(want, PAGE_SIZE - offset_in_page(pos));
		want -= fault_in_iov_iter_readable(from, want);
		if (!want)
			return -EFAULT;

		len = pin_for_write(info, entry, pos, want, slots);
		if (len < 0)
			return len;
		extend = pos + len > size;
		if (extend) {
			ret = daxfs_lock(info, &entry->lock);
			if (ret) {
				unpin_written(info, slots, pos, len, 0);
				return ret;
			}
			size = daxfs_load64(&entry->size);
			if (append && pos != size) {
				daxfs_unlock(info, &entry->lock);
				unpin_written(info, slots, pos, len, 0);
				continue;
			}
			if (pos + len > size)
				daxfs_cache_zero(info, entry, size, pos + len);
		}

		copied = copy_to_slots(info, slots, pos, len, from);

		/*
		 * The size goes before the dirty flag. A flush clears the flag
		 * before it looks at the size, so it cannot miss the data.
		 */
		if (extend) {
			smp_wmb();
			if (copied && pos + copied > size)
				daxfs_store64(&entry->size, pos + copied);
		}
		if (copied)
			daxfs_touch(inode, ATTR_MTIME | ATTR_CTIME);
		if (extend)
			daxfs_unlock(info, &entry->lock);
		unpin_written(info, slots, pos, len, copied);

		if (copied) {
			iocb->ki_pos = pos + copied;
			return copied;
		}
		if (fatal_signal_pending(current))
			return -EINTR;
		if (++tries > 100)
			return -EFAULT;
	}
}

static ssize_t daxfs_do_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret, total = 0;

	daxfs_refresh_inode(inode);
	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		return ret;
	ret = file_remove_privs(iocb->ki_filp);
	if (ret)
		return ret;

	while (iov_iter_count(from)) {
		ret = write_some(iocb, from);
		if (ret < 0)
			break;
		total += ret;
		cond_resched();
	}
	daxfs_refresh_inode(inode);
	return total ?: ret;
}

static ssize_t daxfs_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret;

	if (iocb->ki_flags & IOCB_NOWAIT) {
		if (!inode_trylock(inode))
			return -EAGAIN;
	} else {
		inode_lock(inode);
	}
	ret = daxfs_do_write(iocb, from);
	inode_unlock(inode);

	return ret > 0 ? generic_write_sync(iocb, ret) : ret;
}

static void set_size(struct daxfs_info *info, struct daxfs_inode_entry *entry,
		     u64 size)
{
	u64 old = daxfs_load64(&entry->size);

	if (size > old) {
		/* Bytes past the end may be left from before, or from a mapping */
		daxfs_cache_zero(info, entry, old, size);
		smp_wmb();
		daxfs_store64(&entry->size, size);
		return;
	}

	if (size < daxfs_load64(&entry->host_valid))
		daxfs_store64(&entry->host_valid, size);
	daxfs_store64(&entry->size, size);
	smp_mb();
	daxfs_cache_zero(info, entry, size, old);
}

int daxfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		  struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	int ret;

	daxfs_refresh_inode(inode);
	ret = setattr_prepare(idmap, dentry, attr);
	if (ret)
		return ret;
	ret = daxfs_lock(info, &entry->lock);
	if (ret)
		return ret;

	if (attr->ia_valid & ATTR_SIZE) {
		/* truncate() leaves the times to the filesystem */
		if (attr->ia_size != daxfs_load64(&entry->size) &&
		    !(attr->ia_valid & (ATTR_MTIME | ATTR_CTIME))) {
			attr->ia_mtime = attr->ia_ctime = current_time(inode);
			attr->ia_valid |= ATTR_MTIME | ATTR_CTIME;
		}
		set_size(info, entry, attr->ia_size);
	}
	if (attr->ia_valid & ATTR_MODE)
		daxfs_store32(&entry->mode,
			      (le32_to_cpu(entry->mode) & S_IFMT) |
			      (attr->ia_mode & S_IALLUGO));
	if (attr->ia_valid & ATTR_UID)
		daxfs_store32(&entry->uid,
			      from_kuid(&init_user_ns, attr->ia_uid));
	if (attr->ia_valid & ATTR_GID)
		daxfs_store32(&entry->gid,
			      from_kgid(&init_user_ns, attr->ia_gid));
	if (attr->ia_valid & ATTR_MTIME)
		WRITE_ONCE(entry->mtime, daxfs_encode_time(attr->ia_mtime));
	if (attr->ia_valid & ATTR_CTIME)
		WRITE_ONCE(entry->ctime, daxfs_encode_time(attr->ia_ctime));
	daxfs_entry_changed(entry);
	daxfs_unlock(info, &entry->lock);

	if (attr->ia_valid & ATTR_SIZE)
		truncate_setsize(inode, attr->ia_size);
	setattr_copy(idmap, inode, attr);
	daxfs_refresh_inode(inode);
	return 0;
}

/*
 * ============================================================================
 * Mappings
 * ============================================================================
 *
 * Shared and private mappings map the page in the cache. The page tables do
 * not hold a reference to it, so the inode keeps a pin for every page that may
 * be mapped, until the last mapping of the file is gone or the cache runs out
 * of room. Pages mapped writable have a write pin instead.
 */

#define MAP_PIN(slot, write)	xa_mk_value(((unsigned long)(slot) << 1) | (write))
#define MAP_PIN_SLOT(pin)	(xa_to_value(pin) >> 1)
#define MAP_PIN_WRITE(pin)	(xa_to_value(pin) & 1)

static void drop_map_pin(struct daxfs_info *info, void *pin)
{
	if (MAP_PIN_WRITE(pin))
		daxfs_cache_dirty(info, MAP_PIN_SLOT(pin));
	daxfs_cache_put(info, MAP_PIN_SLOT(pin), MAP_PIN_WRITE(pin));
}

void daxfs_drop_map_pins(struct inode *inode)
{
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	unsigned long pgoff;
	void *pin;

	xa_for_each(&di->map_pins, pgoff, pin)
		drop_map_pin(info, pin);
	xa_destroy(&di->map_pins);
}

/* If this mount has @slot pinned for mappings, unmap it and drop the pin */
bool daxfs_unmap_slot(struct daxfs_info *info, u64 slot)
{
	u64 tag = daxfs_load64(&daxfs_cache_slot(info, slot)->tag);
	u64 pgoff = DAXFS_TAG_PGOFF(tag);
	struct inode *inode = ilookup(info->sb, DAXFS_TAG_INO(tag));
	struct daxfs_inode_info *di;
	bool dropped = false;
	void *pin;

	if (!inode)
		return false;
	di = DAXFS_I(inode);
	/* Two faults may each try to unmap a page of the other's file */
	if (mutex_trylock(&di->map_lock)) {
		pin = xa_load(&di->map_pins, pgoff);
		if (pin && MAP_PIN_SLOT(pin) == slot) {
			unmap_mapping_range(inode->i_mapping,
					    (loff_t)pgoff << PAGE_SHIFT,
					    PAGE_SIZE, 0);
			xa_erase(&di->map_pins, pgoff);
			drop_map_pin(info, pin);
			dropped = true;
		}
		mutex_unlock(&di->map_lock);
	}
	iput(inode);
	return dropped;
}

/* No fault maps a page again once info->stopping is set */
void daxfs_unmap_inode(struct inode *inode)
{
	struct daxfs_inode_info *di = DAXFS_I(inode);

	mutex_lock(&di->map_lock);
	unmap_mapping_range(inode->i_mapping, 0, 0, 0);
	daxfs_drop_map_pins(inode);
	mutex_unlock(&di->map_lock);
}

/* Returns 0 if map_pins has taken over the pin on @slot */
static int add_map_pin(struct inode *inode, u64 pgoff, u64 slot, bool write)
{
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	void *old = xa_load(&di->map_pins, pgoff);
	int ret;

	if (old && (MAP_PIN_WRITE(old) || !write)) {
		daxfs_cache_put(info, slot, write);
		return 0;
	}
	ret = xa_err(xa_store(&di->map_pins, pgoff, MAP_PIN(slot, write),
			      GFP_KERNEL));
	if (!ret && old)
		drop_map_pin(info, old);
	return ret;
}

static vm_fault_t insert_slot(struct vm_fault *vmf, struct daxfs_info *info,
			      u64 slot, bool write)
{
	struct vm_area_struct *vma = vmf->vma;
	void *data = daxfs_cache_data(info, slot);
	phys_addr_t phys = daxfs_mem_phys(info, data - info->mem);
	unsigned long pfn = PHYS_PFN(phys);

	if (!phys)
		return VM_FAULT_SIGBUS;
	if (!(vma->vm_flags & VM_SHARED)) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
		return vmf_insert_mixed(vma, vmf->address,
					__pfn_to_pfn_t(pfn, PFN_DEV));
#else
		return vmf_insert_mixed(vma, vmf->address, pfn);
#endif
	}
	/* The page may be mapped read-only, and would stay so */
	if (write)
		zap_special_vma_range(vma, vmf->address & PAGE_MASK, PAGE_SIZE);
	return vmf_insert_pfn_prot(vma, vmf->address, pfn,
				   write ? vm_get_page_prot(vma->vm_flags) :
					   vma->vm_page_prot);
}

/*
 * A write to a private mapping also gets the shared page, mapped read-only.
 * The write then faults again, and the kernel copies the page for it.
 */
static vm_fault_t daxfs_fault(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	bool write = (vmf->flags & FAULT_FLAG_WRITE) &&
		     (vmf->vma->vm_flags & VM_SHARED);
	vm_fault_t ret;
	s64 slot;

	if ((u64)vmf->pgoff << PAGE_SHIFT >= daxfs_load64(&di->entry->size))
		return VM_FAULT_SIGBUS;

	if (write) {
		sb_start_pagefault(inode->i_sb);
		daxfs_touch(inode, ATTR_MTIME | ATTR_CTIME);
	}

	slot = daxfs_cache_get(info, di->entry, vmf->pgoff,
			       write ? DAXFS_GET_WRITE : 0);
	if (slot < 0) {
		if (slot == -EINTR || READ_ONCE(info->stopping))
			ret = VM_FAULT_NOPAGE;	/* About to be killed */
		else
			ret = vmf_error(slot);
		goto out;
	}

	mutex_lock(&di->map_lock);
	if (READ_ONCE(info->stopping)) {
		daxfs_cache_put(info, slot, write);
		ret = VM_FAULT_NOPAGE;
	} else if (add_map_pin(inode, vmf->pgoff, slot, write)) {
		daxfs_cache_put(info, slot, write);
		ret = VM_FAULT_OOM;
	} else {
		ret = insert_slot(vmf, info, slot, write);
	}
	mutex_unlock(&di->map_lock);
out:
	if (write)
		sb_end_pagefault(inode->i_sb);
	/* SIGBUS would kill init, and the kernel panics without it */
	if (unlikely(READ_ONCE(info->stopping)) && ret == VM_FAULT_NOPAGE)
		schedule_timeout_idle(HZ / 10);
	return ret;
}

static void daxfs_vm_open(struct vm_area_struct *vma)
{
	struct daxfs_inode_info *di = DAXFS_I(file_inode(vma->vm_file));

	mutex_lock(&di->map_lock);
	di->map_count++;
	mutex_unlock(&di->map_lock);
}

static void daxfs_vm_close(struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(vma->vm_file);
	struct daxfs_inode_info *di = DAXFS_I(inode);

	mutex_lock(&di->map_lock);
	if (!--di->map_count)
		daxfs_drop_map_pins(inode);
	mutex_unlock(&di->map_lock);
}

/* For ptrace() and /proc/pid/mem, which cannot use pages without a reference */
static int daxfs_vm_access(struct vm_area_struct *vma, unsigned long addr,
			   void *buf, int len, int write)
{
	struct inode *inode = file_inode(vma->vm_file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_entry *entry = DAXFS_I(inode)->entry;
	u64 pos = addr - vma->vm_start + ((u64)vma->vm_pgoff << PAGE_SHIFT);
	void *data;
	s64 slot;

	if (write && !(vma->vm_flags & VM_SHARED))
		return -EINVAL;
	if (pos >= daxfs_load64(&entry->size))
		return -EINVAL;
	len = min_t(size_t, len, PAGE_SIZE - offset_in_page(pos));

	slot = daxfs_cache_get(info, entry, pos >> PAGE_SHIFT,
			       write ? DAXFS_GET_WRITE : 0);
	if (slot < 0)
		return slot;
	data = daxfs_cache_data(info, slot) + offset_in_page(pos);
	if (write) {
		memcpy(data, buf, len);
		daxfs_cache_dirty(info, slot);
	} else {
		memcpy(buf, data, len);
	}
	daxfs_cache_put(info, slot, write);
	return len;
}

static const struct vm_operations_struct daxfs_vm_ops = {
	.open		= daxfs_vm_open,
	.close		= daxfs_vm_close,
	.fault		= daxfs_fault,
	.pfn_mkwrite	= daxfs_fault,
	.access		= daxfs_vm_access,
};

static int daxfs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	file_accessed(file);

	/* vmf_insert_pfn_prot() does not take private mappings */
	vm_flags_set(vma, vma->vm_flags & VM_SHARED ? VM_PFNMAP : VM_MIXEDMAP);
	vma->vm_ops = &daxfs_vm_ops;
	daxfs_vm_open(vma);
	return 0;
}

/*
 * ============================================================================
 * File locks
 * ============================================================================
 */

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
#define lock_type(fl)	((fl)->fl_type)
#define lock_flags(fl)	((fl)->fl_flags)
#else
#define lock_type(fl)	((fl)->c.flc_type)
#define lock_flags(fl)	((fl)->c.flc_flags)
#endif

static bool try_shared_flock(struct daxfs_info *info,
			     struct daxfs_inode_entry *entry, bool exclusive)
{
	u64 mine = BIT_ULL(info->idx);
	u64 old, new, others, cur = daxfs_load64(&entry->flock);

	do {
		old = cur;
		others = old & ~(mine | DAXFS_FLOCK_EX);
		if (others && (exclusive || (old & DAXFS_FLOCK_EX)))
			return false;
		new = others | mine | (exclusive ? DAXFS_FLOCK_EX : 0);
		cur = daxfs_cas64(&entry->flock, old, new);
	} while (cur != old);
	return true;
}

/*
 * The VFS sorts out the open files of this mount among themselves, and the
 * inode entry has which mounts hold the lock. private_data is set while the
 * file holds it.
 */
static int daxfs_flock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct daxfs_info *info = DAXFS_SB(inode->i_sb);
	struct daxfs_inode_info *di = DAXFS_I(inode);
	u64 mine = BIT_ULL(info->idx);
	int type = lock_type(fl);
	bool locked;
	int ret;

	if (!(lock_flags(fl) & FL_FLOCK))
		return -ENOLCK;

	ret = locks_lock_file_wait(file, fl);
	if (ret && type != F_UNLCK)
		return ret;

	while (type != F_UNLCK) {
		mutex_lock(&di->flock_mutex);
		locked = try_shared_flock(info, di->entry, type == F_WRLCK);
		if (locked && !file->private_data) {
			file->private_data = file;
			di->flock_count++;
		}
		mutex_unlock(&di->flock_mutex);
		if (locked)
			return 0;

		ret = IS_SETLKW(cmd) ? 0 : -EAGAIN;
		if (!ret && msleep_interruptible(5))
			ret = -ERESTARTSYS;
		if (ret) {
			lock_type(fl) = F_UNLCK;
			locks_lock_file_wait(file, fl);
			lock_type(fl) = type;
			break;
		}
	}

	mutex_lock(&di->flock_mutex);
	if (file->private_data) {
		file->private_data = NULL;
		if (!--di->flock_count && !daxfs_fenced(info))
			daxfs_change64(&di->entry->flock,
				       mine | DAXFS_FLOCK_EX, 0);
	}
	mutex_unlock(&di->flock_mutex);
	return ret;
}

/*
 * ============================================================================
 * Everything else
 * ============================================================================
 */

static int daxfs_file_open(struct inode *inode, struct file *file)
{
	daxfs_refresh_inode(inode);
	return 0;
}

static loff_t daxfs_llseek(struct file *file, loff_t offset, int whence)
{
	daxfs_refresh_inode(file_inode(file));
	return generic_file_llseek(file, offset, whence);
}

int daxfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	return daxfs_sync(DAXFS_SB(file_inode(file)->i_sb));
}

long daxfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct daxfs_info *info = DAXFS_SB(file_inode(file)->i_sb);
	u64 id;
	int fd;

	switch (cmd) {
	case DAXFS_IOC_GET_DMABUF:
		if (!info->dmabuf)
			return -ENOENT;
		get_dma_buf(info->dmabuf);
		fd = dma_buf_fd(info->dmabuf, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			dma_buf_put(info->dmabuf);
		return fd;
	case DAXFS_IOC_DECLARE_DEAD:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (copy_from_user(&id, (void __user *)arg, sizeof(id)))
			return -EFAULT;
		return daxfs_declare_dead(info, id);
	}
	return -ENOTTY;
}

const struct file_operations daxfs_file_ops = {
	.open		= daxfs_file_open,
	.llseek		= daxfs_llseek,
	.read_iter	= daxfs_read_iter,
	.write_iter	= daxfs_write_iter,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
	.mmap		= daxfs_file_mmap,
	.fsync		= daxfs_fsync,
	.flock		= daxfs_flock,
	.unlocked_ioctl	= daxfs_ioctl,
};

const struct inode_operations daxfs_file_inode_ops = {
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
	.permission	= daxfs_permission,
};

const struct inode_operations daxfs_symlink_inode_ops = {
	.get_link	= simple_get_link,
	.getattr	= daxfs_getattr,
	.setattr	= daxfs_setattr,
};
