# DAXFS

**A simple filesystem for kernels that share memory.**

DAXFS puts one tree and one page cache in shared memory, in front of a directory on the host. Several kernels mount it at the same time and read and write the same files. Each page of a file is in memory once, no matter how many kernels use it, and changes are written back to the original files.

It is made for [multikernel](https://github.com/multikernel), where several kernels run side by side on one machine. It needs byte-addressable memory that all of them can map, and does not run on block devices.

## Features

- **One copy of everything** - `read()`, `write()` and all mappings use the page in shared memory. Ten kernels that run the same program share one copy of its code.
- **Concurrent writers** - Every kernel can create, write, rename and delete in the same directories. There is no server and no master.
- **Instantly visible** - All mounts look at the same memory, so a change in one is there in all others, with nothing to invalidate.
- **Your files stay files** - Changes go back to the same paths in the host directory, without a daemon and without an image format.
- **Survives crashes** - When a kernel dies, the others release its locks and finish what it was doing. Another one can take over the disk I/O.

## Use Cases

- **Container images** - Many kernel instances boot from one Docker image and write to it together.
- **Model weights** - Inference servers in different kernels map the same copy of the weights.
- **Shared working directories** - Kernels exchange files at memory speed.

## Building

```bash
make              # kernel module and tools
make tests        # test programs, run them with tests/test_daxfs.sh as root
make CRASH_TEST=1 # module that can also be tested for crashes
```

Linux 6.8 or later is needed.

## Usage

```bash
# Put a region in front of /srv/data and mount it
mkdaxfs -d /srv/data -H /dev/dma_heap/system -m /mnt

# The same in memory at a known address, which mount and other kernels can use
mkdaxfs -d /srv/data -D /dev/mem -p 0x100000000 -s 1G
mount -t daxfs -o phys=0x100000000,size=0x40000000,export=/srv/data none /mnt

# In the other kernels
mount -t daxfs -o phys=0x100000000,size=0x40000000 none /mnt
```

Only access the directory through DAXFS while a region is in front of it. Changes made behind its back are not noticed and may be overwritten.

To reboot or to start over, unmount everything, which writes back all changes, and run `mkdaxfs` again.

### mkdaxfs Options

| Option | Description |
|--------|-------------|
| `-d, --directory DIR` | The host directory |
| `-H, --heap PATH` | Allocate from a DMA heap, needs `-m` |
| `-D, --dax PATH` | Use a device, such as `/dev/dax0.0` or `/dev/lazy_cma` |
| `-p, --phys ADDR` | Use memory at this address, with `-D /dev/mem` |
| `-s, --size SIZE` | Size of the region (default: enough to cache all files, about 1.5 times their size) |
| `-m, --mountpoint DIR` | Mount memory from a heap there, and do the disk I/O from this mount. It would be freed when `mkdaxfs` ends otherwise. For a device, use `mount` as above |
| `-i, --inodes N` | Room for this many files and names (default: one per 8 KB of the region) |
| `-n, --participants N` | How many mounts can share the region (default 16, at most 63) |

### Mount Options

| Option | Description |
|--------|-------------|
| `phys=ADDR`, `size=SIZE` | Where the region is |
| `dmabuf=FD` | The region as a dma-buf, with `fsconfig(FSCONFIG_SET_FD)` |
| `export=DIR` | Do the disk I/O. One mount has to, in the kernel that has the directory |
| `recover` | Everyone who had the region mounted is gone, for example after a reboot that left the memory intact |

If the mount that does the disk I/O goes away, the others keep working on what is in memory. `fsync()` fails, and reading a page that is not cached waits. Any mount that can reach the directory takes over with `mount -o remount,export=DIR /mnt`. If the last one has crashed, this first looks at every file in the directory, as some changes to it may not have reached the disk.

### When a Kernel Shuts Down

It may still have the region mounted, for example as its root filesystem. It then gives up its place by itself, and the other kernels release what it had within a few seconds. What it has written stays in memory and is written back as usual.

### When a Kernel Crashes

A kernel that stops responding shows up in the log of the others after 30 seconds. They do not act on it, as a kernel that is only slow would go on writing to files that it believes to have locked. Once you are sure that it has stopped, tell one of the others:

```bash
daxfs-inspect status -m /mnt                      # lists the participants
daxfs-inspect declare-dead 0x6955b0c103 -m /mnt
```

Its locks are released, unfinished renames are completed, and pages it was writing to are written back. Other kernels only ever wait if they need something that the dead one had locked.

If all kernels are gone but the memory is intact, mount with `recover,export=DIR`. If the memory is lost, so are the changes since the last write-back, like with any page cache. Changes are written back every five seconds, and on `sync()` and `fsync()`.

Files without a name of their own are kept in `.daxfs` in the host directory: new ones until their data is on disk, and deleted ones until they are closed. If a crash leaves files there, `mkdaxfs` says so and does not touch them.

## How It Works

A region has a fixed layout, defined in `include/daxfs_format.h`:

```
Superblock
Tree:        hash table of names | inodes | names | symlink targets
Page cache:  sets of slots | pins | fill bitmap | data
```

**Tree.** Inodes and names are two arrays, and a hash table leads to the names. Lookups take no locks. A name is a single word that holds the inode it points to, so it changes in one step. Operations that change something lock the inodes involved, always in the same order.

**Page cache.** Each page belongs in one of 16 slots, so there can never be two copies. A kernel counts the slots that it uses, and a slot is only given to another page when no kernel uses it.

**Disk I/O.** The mount with `export=DIR` runs two kernel threads. One reads pages that are asked for. The other writes changes back. A new or renamed file only gets its name on the host once its data is on disk, so replacing a file by renaming another over it is as safe as on a local filesystem.

**Locks.** They hold the id of the mount that took them, which is how the others can tell what a dead kernel had locked. See [Coherence model](docs/COHERENCE.md) for what the memory must provide.

## Limitations

- Renaming a directory fails with `EXDEV`, so `mv` copies it. Hard links cannot be created, and files that came with several names cannot be renamed. This keeps every path fixed, which makes the write-back simple
- No device nodes, FIFOs or sockets. `mkdaxfs` skips them, as well as mount points below the directory
- `flock()` works between kernels. `fcntl()` locks only hold within one
- No extended attributes or ACLs
- Access times are not stored, and writes through a shared mapping only update the modification time when a page is first written to
- The space of a deleted name is used again after the next write-back. If the region is full, creating a file waits for it
- If a symlink is deleted and its inode is used for one with a longer target, the space of the old target is lost until `mkdaxfs` runs again
- Names have up to 255 bytes and files up to 1G pages, which is 4 TB with 4 KB pages
- The host directory must keep the inode numbers of its files. Overlayfs does if all layers are on one filesystem
- All kernels need the same page size
