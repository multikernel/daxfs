# Coherence model

DAXFS coordinates through `cmpxchg`, loads and stores on shared memory. That is only correct if the hardware keeps the caches of all participants coherent, and makes atomic operations of one CPU atomic for all others.

## What works

Several kernels on one machine (multikernel), on ordinary memory that each of them maps as write-back. This includes DMA heaps, dma-bufs and reserved physical memory. For the hardware, they are CPUs of one machine like any others.

## What does not

Several machines that share CXL memory. Most of this hardware does not keep caches coherent between machines, and atomic operations on it are not atomic between them. CXL 3.0 describes memory that would (HDM-DB with back-invalidation), but DAXFS has never been run on it. Before it can be relied on there, at least these need to be shown on the actual hardware:

1. Machines that increment a counter with `cmpxchg` never lose an update.
2. A machine that sees a flag set also sees all data written before the flag.
3. A machine that dies in the middle of a write does not make the memory unusable for the others.

## Rules in the code

All access to fields that kernels share goes through the helpers in `daxfs/coherence.h`. They convert from little-endian and have the memory barriers that go with each kind of access:

| Helper | Use |
|--------|-----|
| `daxfs_cas64()`, `daxfs_add64()`, `daxfs_add32()`, `daxfs_change64()` | Atomic changes, full barriers |
| `daxfs_publish64()`, `daxfs_observe64()` | Make data reachable, and follow the pointer to it |
| `daxfs_load64()`, `daxfs_load32()`, `daxfs_store64()`, `daxfs_store32()` | Single fields, no order |

Three patterns depend on barriers, and are worth checking when something changes:

- A kernel that wants to use a page pins its slot and then checks the state. A kernel that wants to evict the page changes the state and then checks for pins. At least one of them sees the other.
- A kernel that uses an inode sets its bit in `users` and then checks the link count. The flush that frees an inode does so after the link count has become 0, and checks `users`.
- A kernel that looks up a name without a lock reads `name_epoch` before and after. The flush raises it after it has taken deleted names out of the tree, and before they can be used again. So a lookup that has read from a name that is used again sees another value, and starts over.

## When a kernel dies

It may die between any two stores. So every operation leaves the tree in a state that others can use, or has the inode locked. The lock names its owner. After the owner is declared dead, recovery looks at every inode it had locked, completes a rename it had started, and counts the names of the inode again. See `daxfs/participant.c`.
