/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Atomics for memory that several kernels share
 *
 * Everything that participants use to synchronize goes through these helpers.
 * They take and return host-order values of little-endian fields. They are
 * correct within one hardware cache-coherence domain, see docs/COHERENCE.md.
 *
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 */
#ifndef _DAXFS_COHERENCE_H
#define _DAXFS_COHERENCE_H

#include <linux/types.h>
#include <linux/compiler.h>
#include <asm/barrier.h>

/* The read-modify-write helpers are full barriers when they succeed */
static inline u64 daxfs_cas64(__le64 *ptr, u64 old, u64 new)
{
	return le64_to_cpu(cmpxchg(ptr, cpu_to_le64(old), cpu_to_le64(new)));
}

static inline u64 daxfs_load64(const __le64 *ptr)
{
	return le64_to_cpu(READ_ONCE(*ptr));
}

static inline u32 daxfs_load32(const __le32 *ptr)
{
	return le32_to_cpu(READ_ONCE(*ptr));
}

static inline void daxfs_store64(__le64 *ptr, u64 val)
{
	WRITE_ONCE(*ptr, cpu_to_le64(val));
}

static inline void daxfs_store32(__le32 *ptr, u32 val)
{
	WRITE_ONCE(*ptr, cpu_to_le32(val));
}

/* Everything stored before is visible to whoever sees @val */
static inline void daxfs_publish64(__le64 *ptr, u64 val)
{
	smp_store_release(ptr, cpu_to_le64(val));
}

static inline u64 daxfs_observe64(const __le64 *ptr)
{
	return le64_to_cpu(smp_load_acquire(ptr));
}

/* Returns the new value */
static inline u64 daxfs_add64(__le64 *ptr, u64 add)
{
	u64 old, cur = daxfs_load64(ptr);

	do {
		old = cur;
		cur = daxfs_cas64(ptr, old, old + add);
	} while (cur != old);
	return old + add;
}

static inline u32 daxfs_add32(__le32 *ptr, u32 add)
{
	__le32 old, cur = READ_ONCE(*ptr);

	do {
		old = cur;
		cur = cmpxchg(ptr, old, cpu_to_le32(le32_to_cpu(old) + add));
	} while (cur != old);
	return le32_to_cpu(old) + add;
}

/* Clear @clear, then set @set. Returns the old value. */
static inline u64 daxfs_change64(__le64 *ptr, u64 clear, u64 set)
{
	u64 old, cur = daxfs_load64(ptr);

	do {
		old = cur;
		cur = daxfs_cas64(ptr, old, (old & ~clear) | set);
	} while (cur != old);
	return old;
}

#endif /* _DAXFS_COHERENCE_H */
