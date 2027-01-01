#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# DAXFS overlay and page cache tests
#
# Usage: sudo ./test_overlay.sh [options]
#
# Options:
#   -k    Keep test environment on failure (for debugging)
#   -v    Verbose output
#
# Requirements:
#   - Root privileges
#   - daxfs.ko module built
#   - mkdaxfs tool built
#   - /dev/dma_heap/system available (or modify HEAP_DEV)

set -e

# Configuration
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
MKDAXFS="$PROJECT_DIR/tools/mkdaxfs"
DAXFS_INSPECT="$PROJECT_DIR/tools/daxfs-inspect"
MODULE="$PROJECT_DIR/daxfs/daxfs.ko"
HEAP_DEV="/dev/dma_heap/system"
IMAGE_SIZE="128M"
SCAN_FILES=3000

# Test directories
TEST_DIR=""
MNT=""
SOURCE_DIR=""
BACKING_FILE=""

# Options
KEEP_ON_FAIL=0
VERBOSE=0

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

#
# Helper functions
#

log() {
    echo -e "$@"
}

log_verbose() {
    if [ "$VERBOSE" -eq 1 ]; then
        echo -e "$@"
    fi
}

pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    log "${GREEN}PASS${NC}: $1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    log "${RED}FAIL${NC}: $1"
    if [ -n "$2" ]; then
        log "      $2"
    fi
}

skip() {
    log "${YELLOW}SKIP${NC}: $1"
}

run_test() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log_verbose "Running: $1"
}

cleanup() {
    log_verbose "Cleaning up..."

    if [ -n "$MNT" ] && mountpoint -q "$MNT" 2>/dev/null; then
        umount "$MNT" 2>/dev/null || true
    fi

    if [ -n "$TEST_DIR" ] && [ -d "$TEST_DIR" ]; then
        rm -rf "$TEST_DIR"
    fi

    if [ "$MODULE_LOADED_BY_US" = "1" ]; then
        rmmod daxfs 2>/dev/null || true
    fi
}

die() {
    log "${RED}ERROR${NC}: $1"
    if [ "$KEEP_ON_FAIL" -eq 0 ]; then
        cleanup
    else
        log "Keeping test environment for debugging"
        log "  Test dir: $TEST_DIR"
    fi
    exit 1
}

ensure_unmounted() {
    if [ -n "$MNT" ] && mountpoint -q "$MNT" 2>/dev/null; then
        umount "$MNT" 2>/dev/null || true
    fi
}

setup() {
    if [ "$(id -u)" -ne 0 ]; then
        die "Must run as root"
    fi

    if [ ! -f "$MKDAXFS" ]; then
        die "mkdaxfs not found at $MKDAXFS - run 'make' first"
    fi

    if [ ! -f "$MODULE" ]; then
        die "daxfs.ko not found at $MODULE - run 'make' first"
    fi

    if [ ! -e "$HEAP_DEV" ]; then
        die "DMA heap not found at $HEAP_DEV"
    fi

    # Load module if needed
    MODULE_LOADED_BY_US=0
    if ! lsmod | grep -q "^daxfs"; then
        log_verbose "Loading daxfs module..."
        insmod "$MODULE" || die "Failed to load module"
        MODULE_LOADED_BY_US=1
    fi

    # Create test directories
    TEST_DIR=$(mktemp -d /tmp/daxfs_test.XXXXXX)
    SOURCE_DIR="$TEST_DIR/source"
    MNT="$TEST_DIR/mnt"
    BACKING_FILE="$TEST_DIR/backing.img"

    mkdir -p "$SOURCE_DIR" "$MNT"

    # Create source content
    echo "Hello from base image" > "$SOURCE_DIR/hello.txt"
    echo "Original content" > "$SOURCE_DIR/modify_me.txt"
    mkdir -p "$SOURCE_DIR/subdir"
    echo "File in subdir" > "$SOURCE_DIR/subdir/nested.txt"
    ln -s hello.txt "$SOURCE_DIR/link_to_hello"

    log_verbose "Test directory: $TEST_DIR"
}

#
# Static image tests (read-only, no overlay)
#

test_static_create() {
    run_test "Static image creation and mount"

    "$MKDAXFS" -d "$SOURCE_DIR" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -m "$MNT" \
        || { fail "Static create" "mkdaxfs failed"; return; }

    if ! mountpoint -q "$MNT"; then
        fail "Static create" "Mount point not active"
        return
    fi

    pass "Static image creation and mount"
}

test_static_read() {
    run_test "Read files from static image"

    local content
    content=$(cat "$MNT/hello.txt") || {
        fail "Static read" "Failed to read hello.txt"
        return
    }
    if [ "$content" != "Hello from base image" ]; then
        fail "Static read" "hello.txt content mismatch: '$content'"
        return
    fi

    content=$(cat "$MNT/subdir/nested.txt") || {
        fail "Static read" "Failed to read nested file"
        return
    }
    if [ "$content" != "File in subdir" ]; then
        fail "Static read" "nested.txt content mismatch"
        return
    fi

    # Symlink
    if [ ! -L "$MNT/link_to_hello" ]; then
        fail "Static read" "Symlink not visible"
        return
    fi
    local target
    target=$(readlink "$MNT/link_to_hello")
    if [ "$target" != "hello.txt" ]; then
        fail "Static read" "Symlink target mismatch: '$target'"
        return
    fi

    pass "Read files from static image"
}

test_static_readonly() {
    run_test "Static image is read-only"

    if echo "test" > "$MNT/newfile.txt" 2>/dev/null; then
        fail "Static readonly" "Write should have failed"
        return
    fi

    if echo "modified" > "$MNT/hello.txt" 2>/dev/null; then
        fail "Static readonly" "Modify should have failed"
        return
    fi

    if mkdir "$MNT/newdir" 2>/dev/null; then
        fail "Static readonly" "mkdir should have failed"
        return
    fi

    pass "Static image is read-only"
}

test_static_overlay() {
    run_test "Writable image without a backing file"

    ensure_unmounted
    "$MKDAXFS" -d "$SOURCE_DIR" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -O 16M -V \
        -m "$MNT" \
        || { fail "Static overlay" "mkdaxfs failed"; return; }

    if [ "$(cat "$MNT/hello.txt")" != "Hello from base image" ] ||
       [ "$(cat "$MNT/subdir/nested.txt")" != "File in subdir" ]; then
        fail "Static overlay" "Wrong base image data"
        return
    fi

    if ! echo "more" >> "$MNT/modify_me.txt" ||
       ! echo "new" > "$MNT/subdir/new.txt" || ! rm "$MNT/hello.txt"; then
        fail "Static overlay" "Image is not writable"
        return
    fi
    echo 2 > /proc/sys/vm/drop_caches

    if [ "$(cat "$MNT/modify_me.txt")" != $'Original content\nmore' ] ||
       [ "$(cat "$MNT/subdir/new.txt")" != "new" ] ||
       [ -e "$MNT/hello.txt" ]; then
        fail "Static overlay" "Changes were lost"
        return
    fi

    pass "Writable image without a backing file"
}

test_static_overlay_options() {
    run_test "Overlay options of images without a backing file"

    local image="$TEST_DIR/image.daxfs"

    "$MKDAXFS" -d "$SOURCE_DIR" -o "$image" -O 16M > /dev/null \
        || { fail "Overlay options" "mkdaxfs failed"; return; }
    if [ "$(stat -c %s "$image")" -le $((16 * 1024 * 1024)) ]; then
        fail "Overlay options" "Image file has no overlay"
        return
    fi

    if "$MKDAXFS" -d "$SOURCE_DIR" -o "$image" -B 65536 > /dev/null 2>&1; then
        fail "Overlay options" "-B was accepted without -O"
        return
    fi
    if "$MKDAXFS" -d "$SOURCE_DIR" -o "$image" -C 64 > /dev/null 2>&1; then
        fail "Overlay options" "-C was accepted without a backing file"
        return
    fi

    pass "Overlay options of images without a backing file"
}

test_static_short_read() {
    run_test "mkdaxfs fails if a source file cannot be read"

    # sysfs files claim to be a page long, but hold less
    if "$MKDAXFS" -d /sys/devices/virtual/net/lo/statistics \
            -o "$TEST_DIR/short.daxfs" > /dev/null 2> "$TEST_DIR/short.err"; then
        fail "Short read" "mkdaxfs succeeded"
        return
    fi
    if ! grep -q "short read" "$TEST_DIR/short.err"; then
        fail "Short read" "Unexpected error: $(cat "$TEST_DIR/short.err")"
        return
    fi

    pass "mkdaxfs fails if a source file cannot be read"
}

test_static_empty_file() {
    run_test "mkdaxfs accepts an empty source file"

    mkdir -p "$TEST_DIR/empty_src"
    : > "$TEST_DIR/empty_src/empty"
    if ! "$MKDAXFS" -d "$TEST_DIR/empty_src" \
            -o "$TEST_DIR/empty.daxfs" > /dev/null 2> "$TEST_DIR/empty.err"; then
        fail "Empty file" "Unexpected error: $(cat "$TEST_DIR/empty.err")"
        return
    fi

    pass "mkdaxfs accepts an empty source file"
}

test_static_zero_size_virtual_file() {
    run_test "mkdaxfs fails if a source file has data past st_size"

    # procfs files report st_size 0 but return data on read
    if [ ! -d /proc/sys/kernel/random ]; then
        skip "procfs random directory not available"
        return
    fi
    if "$MKDAXFS" -d /proc/sys/kernel/random \
            -o "$TEST_DIR/zero.daxfs" > /dev/null 2> "$TEST_DIR/zero.err"; then
        fail "Size mismatch" "mkdaxfs succeeded"
        return
    fi
    if ! grep -q "more data than st_size" "$TEST_DIR/zero.err"; then
        fail "Size mismatch" "Unexpected error: $(cat "$TEST_DIR/zero.err")"
        return
    fi

    pass "mkdaxfs fails if a source file has data past st_size"
}

#
# Split mode tests (overlay + pcache)
#

setup_split() {
    log ""
    log "DAXFS Split Mode Tests (overlay + page cache)"
    log "=============================================="

    ensure_unmounted

    # Create richer source content for split/pcache testing
    SPLIT_SOURCE="$TEST_DIR/split_source"
    mkdir -p "$SPLIT_SOURCE"

    echo "Hello from split base" > "$SPLIT_SOURCE/hello.txt"
    echo "Original split content" > "$SPLIT_SOURCE/modify_me.txt"
    echo "Base file for peer revalidation" > "$SPLIT_SOURCE/rv_base.txt"
    mkdir -p "$SPLIT_SOURCE/subdir"
    echo "Nested split file" > "$SPLIT_SOURCE/subdir/nested.txt"
    mkdir -p "$SPLIT_SOURCE/scan"
    (cd "$SPLIT_SOURCE/scan" && seq -f "f%g" 0 $((SCAN_FILES - 1)) | xargs touch)
    ln -s hello.txt "$SPLIT_SOURCE/link_to_hello"

    # Create a multi-page file (at least 4 pages on any page size)
    PAGE_SIZE=$(getconf PAGESIZE)
    dd if=/dev/urandom of="$SPLIT_SOURCE/largefile.bin" bs="$PAGE_SIZE" count=4 2>/dev/null
    LARGE_CKSUM=$(md5sum "$SPLIT_SOURCE/largefile.bin" | awk '{print $1}')
    dd if=/dev/urandom of="$SPLIT_SOURCE/truncbase.bin" bs="$PAGE_SIZE" count=4 2>/dev/null
    dd if=/dev/urandom of="$SPLIT_SOURCE/shortwrite.bin" bs="$PAGE_SIZE" count=1 2>/dev/null

    # Create more files to exercise multiple cache slots
    for i in $(seq 1 10); do
        echo "File number $i with some padding data to fill it out" > "$SPLIT_SOURCE/file_$i.txt"
    done

    log_verbose "Split source: $SPLIT_SOURCE"
    log_verbose "Backing file: $BACKING_FILE"
}

test_split_create() {
    run_test "Split-mode image creation"

    "$MKDAXFS" -d "$SPLIT_SOURCE" -H "$HEAP_DEV" -s "$IMAGE_SIZE" \
        -m "$MNT" -o "$BACKING_FILE" \
        || { fail "Split create" "mkdaxfs failed"; return; }

    if [ ! -f "$BACKING_FILE" ]; then
        fail "Split create" "Backing file not created"
        return
    fi

    local backing_size
    backing_size=$(stat -c %s "$BACKING_FILE")
    if [ "$backing_size" -eq 0 ]; then
        fail "Split create" "Backing file is empty"
        return
    fi

    if ! mountpoint -q "$MNT"; then
        fail "Split create" "Mount point not active"
        return
    fi

    log_verbose "  Backing file size: $backing_size bytes"
    pass "Split-mode image creation"
}

test_split_read_files() {
    run_test "Read files through page cache"

    local content
    content=$(cat "$MNT/hello.txt") || {
        fail "Split read" "Failed to read hello.txt"
        return
    }
    if [ "$content" != "Hello from split base" ]; then
        fail "Split read" "hello.txt content mismatch: '$content'"
        return
    fi

    content=$(cat "$MNT/subdir/nested.txt") || {
        fail "Split read" "Failed to read nested file"
        return
    }
    if [ "$content" != "Nested split file" ]; then
        fail "Split read" "nested.txt content mismatch"
        return
    fi

    # Read numbered files
    for i in $(seq 1 10); do
        content=$(cat "$MNT/file_$i.txt") || {
            fail "Split read" "Failed to read file_$i.txt"
            return
        }
        if [ "$content" != "File number $i with some padding data to fill it out" ]; then
            fail "Split read" "file_$i.txt content mismatch"
            return
        fi
    done

    pass "Read files through page cache"
}

test_split_large_file() {
    run_test "Multi-page file through page cache"

    local mount_cksum
    mount_cksum=$(md5sum "$MNT/largefile.bin" | awk '{print $1}') || {
        fail "Split large file" "Failed to read largefile.bin"
        return
    }

    if [ "$mount_cksum" != "$LARGE_CKSUM" ]; then
        fail "Split large file" "Checksum mismatch: $mount_cksum != $LARGE_CKSUM"
        return
    fi

    pass "Multi-page file through page cache"
}

test_split_symlink() {
    run_test "Symlinks work with page cache"

    if [ ! -L "$MNT/link_to_hello" ]; then
        fail "Split symlink" "Symlink not visible"
        return
    fi

    local target
    target=$(readlink "$MNT/link_to_hello")
    if [ "$target" != "hello.txt" ]; then
        fail "Split symlink" "Symlink target mismatch: '$target'"
        return
    fi

    local content
    content=$(cat "$MNT/link_to_hello") || {
        fail "Split symlink" "Failed to read through symlink"
        return
    }
    if [ "$content" != "Hello from split base" ]; then
        fail "Split symlink" "Content through symlink mismatch"
        return
    fi

    pass "Symlinks work with page cache"
}

#
# Overlay write tests (split mode has overlay auto-enabled)
#

test_overlay_create_file() {
    run_test "Create new file via overlay"

    echo "New overlay file" > "$MNT/overlay_file.txt" \
        || { fail "Overlay create file" "Failed to create file"; return; }

    local content
    content=$(cat "$MNT/overlay_file.txt") || {
        fail "Overlay create file" "Failed to read new file"
        return
    }
    if [ "$content" != "New overlay file" ]; then
        fail "Overlay create file" "Content mismatch: '$content'"
        return
    fi

    pass "Create new file via overlay"
}

test_overlay_modify_file() {
    run_test "Modify existing file via overlay"

    echo "Modified via overlay" > "$MNT/modify_me.txt" \
        || { fail "Overlay modify" "Failed to modify file"; return; }

    local content
    content=$(cat "$MNT/modify_me.txt") || {
        fail "Overlay modify" "Failed to read modified file"
        return
    }
    if [ "$content" != "Modified via overlay" ]; then
        fail "Overlay modify" "Content mismatch: '$content'"
        return
    fi

    # Base image files should still be intact through other paths
    local base_content
    base_content=$(cat "$MNT/hello.txt") || {
        fail "Overlay modify" "Base file corrupted"
        return
    }
    if [ "$base_content" != "Hello from split base" ]; then
        fail "Overlay modify" "Base file content changed"
        return
    fi

    pass "Modify existing file via overlay"
}

test_overlay_mkdir() {
    run_test "mkdir via overlay"

    mkdir "$MNT/newdir" \
        || { fail "Overlay mkdir" "Failed to create directory"; return; }

    if [ ! -d "$MNT/newdir" ]; then
        fail "Overlay mkdir" "Directory not visible"
        return
    fi

    echo "file in new dir" > "$MNT/newdir/file.txt" \
        || { fail "Overlay mkdir" "Failed to create file in new dir"; return; }

    local content
    content=$(cat "$MNT/newdir/file.txt") || {
        fail "Overlay mkdir" "Failed to read file in new dir"
        return
    }
    if [ "$content" != "file in new dir" ]; then
        fail "Overlay mkdir" "File content mismatch"
        return
    fi

    pass "mkdir via overlay"
}

test_overlay_unlink() {
    run_test "unlink via overlay (tombstone)"

    rm "$MNT/subdir/nested.txt" \
        || { fail "Overlay unlink" "Failed to remove file"; return; }

    if [ -f "$MNT/subdir/nested.txt" ]; then
        fail "Overlay unlink" "File still visible after unlink"
        return
    fi

    pass "unlink via overlay (tombstone)"
}

test_overlay_rmdir() {
    run_test "rmdir via overlay"

    # subdir should be empty now (nested.txt was deleted)
    rmdir "$MNT/subdir" \
        || { fail "Overlay rmdir" "Failed to remove directory"; return; }

    if [ -d "$MNT/subdir" ]; then
        fail "Overlay rmdir" "Directory still visible after rmdir"
        return
    fi

    pass "rmdir via overlay"
}

test_overlay_symlink() {
    run_test "Create symlink via overlay"

    ln -s overlay_file.txt "$MNT/link_to_overlay" \
        || { fail "Overlay symlink" "Failed to create symlink"; return; }

    if [ ! -L "$MNT/link_to_overlay" ]; then
        fail "Overlay symlink" "Symlink not visible"
        return
    fi

    local content
    content=$(cat "$MNT/link_to_overlay") || {
        fail "Overlay symlink" "Failed to read through symlink"
        return
    }
    if [ "$content" != "New overlay file" ]; then
        fail "Overlay symlink" "Content through symlink mismatch"
        return
    fi

    pass "Create symlink via overlay"
}

test_overlay_rename() {
    run_test "Rename via overlay"

    mv "$MNT/overlay_file.txt" "$MNT/renamed_file.txt" \
        || { fail "Overlay rename" "Failed to rename file"; return; }

    if [ -f "$MNT/overlay_file.txt" ]; then
        fail "Overlay rename" "Old name still exists"
        return
    fi

    if [ ! -f "$MNT/renamed_file.txt" ]; then
        fail "Overlay rename" "New name doesn't exist"
        return
    fi

    local content
    content=$(cat "$MNT/renamed_file.txt") || {
        fail "Overlay rename" "Failed to read renamed file"
        return
    }
    if [ "$content" != "New overlay file" ]; then
        fail "Overlay rename" "Content changed after rename"
        return
    fi

    pass "Rename via overlay"
}

test_overlay_rename_dir() {
    run_test "Rename onto a directory only if it is empty"

    local d="$MNT/rendir"

    mkdir "$d" "$d/src" "$d/full" "$d/empty" &&
        echo src > "$d/src/file" && echo full > "$d/full/file" \
        || { fail "Rename directory" "Failed to set up"; return; }

    if mv -T "$d/src" "$d/full" 2>/dev/null; then
        fail "Rename directory" "Replaced an overlay directory with files in it"
        return
    fi
    if mv -T "$d/src" "$MNT/subdir" 2>/dev/null; then
        fail "Rename directory" "Replaced a base directory with files in it"
        return
    fi
    if [ "$(cat "$d/src/file" "$d/full/file")" != $'src\nfull' ] ||
       [ ! -f "$MNT/subdir/nested.txt" ]; then
        fail "Rename directory" "Files went missing"
        return
    fi

    if ! mv -T "$d/src" "$d/empty" || [ -e "$d/src" ] ||
       [ "$(cat "$d/empty/file")" != src ]; then
        fail "Rename directory" "Failed to replace an empty directory"
        return
    fi

    pass "Rename onto a directory only if it is empty"
}

test_overlay_readdir_recreated() {
    run_test "Recreated base files are listed once"

    local d="$MNT/scan" listed

    rm "$d/f0" "$d/f1" "$d/f2" && echo new > "$d/f0" && mkdir "$d/f1" &&
        echo new > "$d/tmp" && mv "$d/tmp" "$d/f3" \
        || { fail "Recreated files" "Failed to set up"; return; }

    listed=$(ls "$d" | grep -xE 'f[0-3]|tmp' | tr '\n' ' ')
    if [ "$listed" != "f0 f1 f3 " ]; then
        fail "Recreated files" "Listed: $listed"
        return
    fi
    if [ "$(ls -i "$d" | awk '$2 == "f3" { print $1 }')" != \
         "$(stat -c %i "$d/f3")" ]; then
        fail "Recreated files" "Listed with the inode number of the base file"
        return
    fi

    rmdir "$d/f1"
    pass "Recreated base files are listed once"
}

# Usage: check_scan NAME DIRECTORY
check_scan() {
    run_test "$1"

    if [ ! -x "$SCRIPT_DIR/test_readdir" ]; then
        skip "test_readdir not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_readdir" "$2" "$SCAN_FILES" 2>&1) \
        || { fail "$1" "$out"; return; }

    pass "$1"
}

test_overlay_readdir_changes() {
    check_scan "Scan of a base directory while it changes" "$MNT/scan"
}

test_overlay_truncate() {
    run_test "Truncate via overlay"

    truncate -s 5 "$MNT/hello.txt" \
        || { fail "Overlay truncate" "Failed to truncate"; return; }

    local size
    size=$(stat -c %s "$MNT/hello.txt")
    if [ "$size" -ne 5 ]; then
        fail "Overlay truncate" "Size is $size, expected 5"
        return
    fi

    pass "Truncate via overlay"
}

# Builds the same file on the mount and in TEST_DIR, then compares them
make_sparse() {
    local f=$1 size=$2 at=$3
    truncate -s "$size" "$f" &&
        printf x | dd of="$f" bs=1 seek="$at" conv=notrunc 2>/dev/null
}

test_overlay_sparse_read() {
    run_test "read() returns zeros for holes"

    local ref="$TEST_DIR/sparse.ref"
    make_sparse "$MNT/sparse" $((PAGE_SIZE * 3)) $((PAGE_SIZE + 7)) &&
        make_sparse "$ref" $((PAGE_SIZE * 3)) $((PAGE_SIZE + 7)) \
        || { fail "Sparse read" "Failed to create file"; return; }

    if ! cmp "$MNT/sparse" "$ref"; then
        fail "Sparse read" "Content differs from $ref"
        return
    fi

    pass "read() returns zeros for holes"
}

test_overlay_short_write() {
    run_test "Failed write leaves the rest of the page alone"

    if [ ! -x "$SCRIPT_DIR/test_short_write" ]; then
        skip "test_short_write not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_short_write" "$MNT/shortwrite.bin" 2>&1) \
        || { fail "Short write" "$out"; return; }

    pass "Failed write leaves the rest of the page alone"
}

test_overlay_splice() {
    run_test "Splice and sendfile writes"

    if [ ! -x "$SCRIPT_DIR/test_splice" ]; then
        skip "test_splice not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_splice" splice "$MNT" 2>&1) \
        || { fail "Splice write" "$out"; return; }

    pass "Splice and sendfile writes"
}

test_overlay_peer_lookups() {
    run_test "Peer mount revalidates cached lookups"

    if [ ! -x "$SCRIPT_DIR/test_revalidate" ]; then
        skip "test_revalidate not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_revalidate" peer "$MNT" rv_base.txt 2>&1) \
        || { fail "Peer lookups" "$out"; return; }

    pass "Peer mount revalidates cached lookups"
}

test_overlay_extend_base_read() {
    run_test "read() returns zeros past extended base data"

    local ref="$TEST_DIR/extended.ref"
    local size
    size=$(stat -c %s "$SPLIT_SOURCE/largefile.bin")
    cp "$SPLIT_SOURCE/largefile.bin" "$ref" &&
        truncate -s $((size + PAGE_SIZE * 2)) "$MNT/largefile.bin" "$ref" \
        || { fail "Extended base read" "Failed to extend file"; return; }

    if ! cmp "$MNT/largefile.bin" "$ref"; then
        fail "Extended base read" "Content differs from $ref"
        return
    fi

    pass "read() returns zeros past extended base data"
}

test_overlay_truncate_zeroes() {
    run_test "Truncate discards overlay data"

    local f="$MNT/trunc-stale.bin"

    printf 'AAAAAAAAAAAAAAAA' > "$f" &&
        truncate -s 0 "$f" &&
        dd if=/dev/zero of="$f" bs=1 count=1 seek=65536 conv=notrunc status=none \
        || { fail "Truncate overlay" "Failed to truncate and re-extend"; return; }

    if [ -n "$(dd if="$f" bs=16 count=1 status=none | tr -d '\0')" ]; then
        fail "Truncate overlay" "Stale data after truncate"
        return
    fi

    printf 'BBBBBBBBBBBBBBBB' > "$f" &&
        truncate -s 4 "$f" &&
        dd if=/dev/zero of="$f" bs=1 count=1 seek=4096 conv=notrunc status=none \
        || { fail "Truncate overlay" "Failed to truncate a partial page"; return; }

    if [ -n "$(dd if="$f" bs=1 skip=4 count=12 status=none | tr -d '\0')" ]; then
        fail "Truncate overlay" "Stale tail in partial page"
        return
    fi

    rm -f "$f"
    pass "Truncate discards overlay data"
}

test_overlay_truncate_base() {
    run_test "Truncate discards base image data"

    local f="$MNT/truncbase.bin"
    local ref="$TEST_DIR/truncbase.ref"
    local size
    size=$(stat -c %s "$SPLIT_SOURCE/truncbase.bin")
    local cut=$((PAGE_SIZE + 100))

    head -c "$cut" "$SPLIT_SOURCE/truncbase.bin" > "$ref" &&
        truncate -s "$cut" "$f" &&
        truncate -s "$size" "$f" "$ref" \
        || { fail "Truncate base" "Failed to truncate and re-extend"; return; }

    if ! cmp "$f" "$ref"; then
        fail "Truncate base" "Content differs from $ref"
        return
    fi

    pass "Truncate discards base image data"
}

# Dropping the inode cache makes stat() read inodes back from the image
drop_inodes() {
    sync
    echo 2 > /proc/sys/vm/drop_caches
}

test_overlay_base_times() {
    run_test "Base image keeps modification times"

    local f

    for f in hello.txt subdir link_to_hello; do
        if [ "$(stat -c %y "$MNT/$f")" != "$(stat -c %y "$SPLIT_SOURCE/$f")" ]; then
            fail "Base times" "$f: $(stat -c %y "$MNT/$f")"
            return
        fi
    done

    pass "Base image keeps modification times"
}

test_overlay_times() {
    run_test "Times survive inode eviction"

    local d="$MNT/times" f before after
    local when="2001-02-03 04:05:06.123456789 +0000"

    mkdir "$d" "$d/dir" && echo x > "$d/file" && ln -s file "$d/link" &&
        touch -h -d "$when" "$d/file" "$d/dir" "$d/link" \
            "$MNT/file_3.txt" "$MNT/link_to_hello" \
        || { fail "Times" "Failed to set times"; return; }

    drop_inodes
    for f in "$d/file" "$d/dir" "$d/link" "$MNT/file_3.txt" "$MNT/link_to_hello"; do
        if [ "$(TZ=UTC stat -c %y "$f")" != "$when" ]; then
            fail "Times" "$f: $(TZ=UTC stat -c %y "$f")"
            return
        fi
    done
    if [ "$(readlink "$MNT/link_to_hello")" != hello.txt ]; then
        fail "Times" "Symlink lost its target"
        return
    fi

    before=$(date +%s)
    echo y >> "$d/file" && echo y >> "$MNT/file_3.txt" && touch "$d/dir/new" &&
        truncate -s 1 "$MNT/file_4.txt" \
        || { fail "Times" "Failed to modify files"; return; }
    after=$(stat -c %s "$MNT/file_3.txt")

    drop_inodes
    for f in "$d/file" "$d/dir" "$d/dir/new" "$MNT/file_3.txt" "$MNT/file_4.txt"; do
        if [ "$(stat -c %Y "$f")" -lt "$before" ] || [ "$(stat -c %Z "$f")" -lt "$before" ]; then
            fail "Times" "$f was not updated: $(stat -c '%y %z' "$f")"
            return
        fi
    done
    if [ "$(stat -c %s "$MNT/file_3.txt")" != "$after" ]; then
        fail "Times" "Appending to a base file did not last"
        return
    fi

    pass "Times survive inode eviction"
}

test_overlay_wide_offsets() {
    run_test "File offsets past page 1M"

    local f="$MNT/wide.bin" page=1048576

    printf 'LOW' > "$f" &&
        printf 'HIGH' | dd of="$f" bs="$PAGE_SIZE" seek="$page" conv=notrunc status=none \
        || { fail "Wide offsets" "Failed to write past page $page"; return; }

    if [ "$(head -c 3 "$f")" != LOW ] ||
       [ "$(dd if="$f" bs="$PAGE_SIZE" skip="$page" status=none)" != HIGH ]; then
        fail "Wide offsets" "Pages $page apart are mixed up"
        return
    fi

    truncate -s $((PAGE_SIZE * 1073000000)) "$f" && truncate -s 3 "$f" &&
        truncate -s $((PAGE_SIZE * page + 4)) "$f" \
        || { fail "Wide offsets" "Failed to truncate"; return; }

    if [ "$(head -c 3 "$f")" != LOW ] ||
       [ -n "$(dd if="$f" bs="$PAGE_SIZE" skip="$page" status=none | tr -d '\0')" ]; then
        fail "Wide offsets" "Wrong data after truncate"
        return
    fi

    if truncate -s $((PAGE_SIZE * 1073741824)) "$f" 2>/dev/null; then
        fail "Wide offsets" "File grew past the limit"
        return
    fi

    rm -f "$f"
    pass "File offsets past page 1M"
}

test_export_wide_offsets() {
    run_test "Page cache offsets past page 1M"

    local src="$TEST_DIR/export_source" page=1048576

    ensure_unmounted
    mkdir -p "$src" &&
        printf 'LOW' > "$src/big" &&
        printf 'HIGH' | dd of="$src/big" bs="$PAGE_SIZE" seek="$page" conv=notrunc status=none \
        || { fail "Export wide offsets" "Failed to create source"; return; }

    "$MKDAXFS" -X -d "$src" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -m "$MNT" -V \
        || { fail "Export wide offsets" "mkdaxfs failed"; return; }

    if [ "$(head -c 3 "$MNT/big")" != LOW ] ||
       [ "$(dd if="$MNT/big" bs="$PAGE_SIZE" skip="$page" status=none)" != HIGH ]; then
        fail "Export wide offsets" "Pages $page apart are mixed up"
        return
    fi

    pass "Page cache offsets past page 1M"
}

#
# Empty mode tests
#

setup_empty() {
    log ""
    log "DAXFS Empty Mode Tests"
    log "======================"

    ensure_unmounted
}

test_empty_create() {
    run_test "Empty-mode image creation"

    "$MKDAXFS" --empty -H "$HEAP_DEV" -s "$IMAGE_SIZE" -m "$MNT" \
        || { fail "Empty create" "mkdaxfs failed"; return; }

    if ! mountpoint -q "$MNT"; then
        fail "Empty create" "Mount point not active"
        return
    fi

    pass "Empty-mode image creation"
}

test_empty_write() {
    run_test "Write to empty filesystem"

    echo "First file" > "$MNT/first.txt" \
        || { fail "Empty write" "Failed to create first file"; return; }

    mkdir "$MNT/mydir" \
        || { fail "Empty write" "Failed to mkdir"; return; }

    echo "Nested file" > "$MNT/mydir/nested.txt" \
        || { fail "Empty write" "Failed to create nested file"; return; }

    local content
    content=$(cat "$MNT/first.txt") || {
        fail "Empty write" "Failed to read first.txt"
        return
    }
    if [ "$content" != "First file" ]; then
        fail "Empty write" "first.txt content mismatch"
        return
    fi

    content=$(cat "$MNT/mydir/nested.txt") || {
        fail "Empty write" "Failed to read nested file"
        return
    }
    if [ "$content" != "Nested file" ]; then
        fail "Empty write" "nested.txt content mismatch"
        return
    fi

    pass "Write to empty filesystem"
}

test_empty_readdir() {
    run_test "Readdir on empty-mode filesystem"

    local files
    files=$(ls "$MNT" 2>/dev/null) || {
        fail "Empty readdir" "ls failed"
        return
    }

    if ! echo "$files" | grep -q "first.txt"; then
        fail "Empty readdir" "first.txt not listed"
        return
    fi

    if ! echo "$files" | grep -q "mydir"; then
        fail "Empty readdir" "mydir not listed"
        return
    fi

    pass "Readdir on empty-mode filesystem"
}

test_empty_parallel_create() {
    run_test "Parallel creates keep entries apart"

    local workers=8 files=500 w i bad=0

    for w in $(seq $workers); do
        mkdir "$MNT/par$w" || { fail "Parallel create" "mkdir failed"; return; }
    done
    for w in $(seq $workers); do
        (for i in $(seq $files); do echo "$w $i" > "$MNT/par$w/$i"; done) &
    done
    wait

    for w in $(seq $workers); do
        for i in $(seq $files); do
            [ "$(< "$MNT/par$w/$i")" = "$w $i" ] || bad=$((bad + 1))
        done
    done 2>/dev/null

    if [ "$bad" -ne 0 ]; then
        fail "Parallel create" "$bad of $((workers * files)) files are wrong"
        return
    fi

    pass "Parallel creates keep entries apart"
}

# In the root directory, this name's FNV-1a hash is the untyped key of page 0
# of inode 2, the first inode an empty image hands out.
test_empty_key_collision() {
    run_test "File name cannot pose as file data"

    local name=$'\x2a\x28\xce\xd2\x11\x51\x09\x03\x37\xf0\x36\x29\x5f\x3c\x3a\x5a\x31\x4f\x4d\x40'

    truncate -s 4096 "$MNT/victim" && touch "$MNT/$name" \
        || { fail "Key collision" "Failed to create files"; return; }

    if [ "$(stat -c %i "$MNT/victim")" != 2 ]; then
        fail "Key collision" "victim is not inode 2, the name is stale"
        return
    fi

    if ! cmp -n 4096 "$MNT/victim" /dev/zero; then
        fail "Key collision" "A directory entry shows up as file data"
        return
    fi

    rm -f "$MNT/victim" "$MNT/$name"
    pass "File name cannot pose as file data"
}

test_mappings() {
    run_test "Memory mappings"

    if [ ! -x "$SCRIPT_DIR/test_mmap" ]; then
        skip "test_mmap not built"
        return
    fi

    # Deleted files keep their space, so do not take it from other tests
    ensure_unmounted
    "$MKDAXFS" --empty -H "$HEAP_DEV" -s 256M -m "$MNT" \
        || { fail "Memory mappings" "mkdaxfs failed"; return; }

    local out
    out=$("$SCRIPT_DIR/test_mmap" "$MNT" 2>&1) \
        || { fail "Memory mappings" "$(echo "$out" | grep FAIL)"; return; }

    pass "Memory mappings"
}

test_mappings_base() {
    run_test "Memory mappings of base image data"

    if [ ! -x "$SCRIPT_DIR/test_mmap" ]; then
        skip "test_mmap not built"
        return
    fi

    local out

    rm -f "$BACKING_FILE"
    ensure_unmounted
    "$MKDAXFS" -d "$SPLIT_SOURCE" -H "$HEAP_DEV" -s 256M -O 128M -m "$MNT" \
        -o "$BACKING_FILE" \
        || { fail "Base mappings" "mkdaxfs failed"; return; }
    out=$("$SCRIPT_DIR/test_mmap" "$MNT" largefile.bin pcache 2>&1) \
        || { fail "Base mappings" "$(echo "$out" | grep FAIL)"; return; }

    ensure_unmounted
    "$MKDAXFS" -d "$SPLIT_SOURCE" -H "$HEAP_DEV" -s 256M -O 128M -m "$MNT" \
        || { fail "Base mappings" "mkdaxfs without a backing file failed"; return; }
    out=$("$SCRIPT_DIR/test_mmap" "$MNT" largefile.bin 2>&1) \
        || { fail "Base mappings" "embedded: $(echo "$out" | grep FAIL)"; return; }

    pass "Memory mappings of base image data"
}

test_empty_rename_atomic() {
    run_test "Replacing a file never leaves its name missing"

    if [ ! -x "$SCRIPT_DIR/test_rename" ]; then
        skip "test_rename not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_rename" "$MNT" 2>&1) \
        || { fail "Atomic rename" "$out"; return; }

    pass "Replacing a file never leaves its name missing"
}

test_empty_revalidate_races() {
    run_test "Concurrent stat does not race local rename or create"

    if [ ! -x "$SCRIPT_DIR/test_revalidate" ]; then
        skip "test_revalidate not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_revalidate" rename-mount "$MNT" 2>&1) \
        || { fail "Revalidate races" "rename-mount: $out"; return; }
    log_verbose "  rename-mount: $out"

    out=$("$SCRIPT_DIR/test_revalidate" create-race "$MNT" 2>&1) \
        || { fail "Revalidate races" "create-race: $out"; return; }
    log_verbose "  create-race: $out"

    out=$("$SCRIPT_DIR/test_revalidate" sibling-race "$MNT" 2>&1) \
        || { fail "Revalidate races" "sibling-race: $out"; return; }
    log_verbose "  sibling-race: $out"

    pass "Concurrent stat does not race local rename or create"
}

test_empty_exclusive_names() {
    run_test "Two mounts racing for a name cannot both get it"

    if [ ! -x "$SCRIPT_DIR/test_revalidate" ]; then
        skip "test_revalidate not built"
        return
    fi

    local out
    out=$("$SCRIPT_DIR/test_revalidate" exclusive "$MNT" 2>&1) \
        || { fail "Exclusive names" "$out"; return; }
    log_verbose "$out"

    pass "Two mounts racing for a name cannot both get it"
}

test_empty_readdir_changes() {
    mkdir "$MNT/scan"
    check_scan "Scan of an overlay directory while it changes" "$MNT/scan"
}

test_readdir_large_base() {
    run_test "Large base directories are listed in full"

    local src="$TEST_DIR/large_source" d

    for d in a b; do
        mkdir -p "$src/$d"
        (cd "$src/$d" && seq -f "$d%g" "$SCAN_FILES" | xargs touch)
    done
    echo data > "$src/data"

    ensure_unmounted
    "$MKDAXFS" -d "$src" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -m "$MNT" \
        -o "$BACKING_FILE" \
        || { fail "Large base directories" "mkdaxfs failed"; return; }

    for d in a b; do
        if ! diff <(ls "$src/$d") <(ls "$MNT/$d") > /dev/null; then
            fail "Large base directories" \
                 "$(ls "$MNT/$d" | wc -l) of $SCAN_FILES files listed in $d"
            return
        fi
    done

    pass "Large base directories are listed in full"
}

test_readdir_no_space() {
    run_test "Files created in a full overlay are listed"

    local odd i dirs=64

    # A link takes one bucket, and the first one in a directory a second one.
    # Which of the two is the last to fit depends on what came before.
    for odd in 0 1; do
        ensure_unmounted
        "$MKDAXFS" --empty -H "$HEAP_DEV" -s "$IMAGE_SIZE" -B 256 -m "$MNT" \
            || { fail "Full overlay" "mkdaxfs failed"; return; }

        touch "$MNT/file"
        [ "$odd" = 0 ] || ln "$MNT/file" "$MNT/odd"
        for i in $(seq $dirs); do mkdir "$MNT/d$i"; done
        for i in $(seq $dirs); do
            ln "$MNT/file" "$MNT/d$i/link" 2>/dev/null || true
        done

        if [ -e "$MNT/d$dirs/link" ]; then
            fail "Full overlay" "Overlay did not fill up"
            return
        fi
        for i in $(seq $dirs); do
            if [ -e "$MNT/d$i/link" ] && [ -z "$(ls "$MNT/d$i")" ]; then
                fail "Full overlay" "d$i/link exists but is not listed"
                return
            fi
        done
    done

    pass "Files created in a full overlay are listed"
}

test_large_dir() {
    run_test "File is found behind a million deleted ones"

    if [ ! -x "$SCRIPT_DIR/test_large_dir" ]; then
        skip "test_large_dir not built"
        return
    fi

    ensure_unmounted
    "$MKDAXFS" --empty -H "$HEAP_DEV" -s 512M -O 400M -B 2097152 -m "$MNT" \
        || { fail "Large directory" "mkdaxfs failed"; return; }

    local out
    out=$("$SCRIPT_DIR/test_large_dir" "$MNT" 2>&1) \
        || { fail "Large directory" "$out"; return; }

    pass "File is found behind a million deleted ones"
}

test_split_only_empty_files() {
    run_test "Split image with only empty files"

    local src="$TEST_DIR/empty_files"

    mkdir -p "$src"
    touch "$src/file"
    rm -f "$BACKING_FILE"

    ensure_unmounted
    "$MKDAXFS" -d "$src" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -m "$MNT" \
        -o "$BACKING_FILE" \
        || { fail "Only empty files" "mkdaxfs failed"; return; }

    if [ ! -f "$MNT/file" ] || [ -s "$MNT/file" ] ||
       ! echo data > "$MNT/file" || [ "$(cat "$MNT/file")" != data ]; then
        fail "Only empty files" "Empty file is missing or not usable"
        return
    fi

    pass "Split image with only empty files"
}

test_corrupt_directory() {
    run_test "Corrupt base directories are not read out of bounds"

    if [ ! -x "$SCRIPT_DIR/test_corrupt" ]; then
        skip "test_corrupt not built"
        return
    fi

    ensure_unmounted

    local out
    out=$("$SCRIPT_DIR/test_corrupt" "$HEAP_DEV" "$MNT" "$SOURCE_DIR" 2>&1) \
        || { fail "Corrupt directories" "$out"; return; }

    pass "Corrupt base directories are not read out of bounds"
}

# Use up the overlay pool, down to the last directory entry
fill_pool() {
    local i=0

    dd if=/dev/zero of="$MNT/fill" bs="$PAGE_SIZE" status=none 2>/dev/null || true
    while touch "$MNT/fill$i" 2>/dev/null; do
        i=$((i + 1))
    done
}

test_rename_no_space() {
    run_test "Failed rename leaves both files alone"

    ensure_unmounted
    "$MKDAXFS" -d "$SPLIT_SOURCE" -H "$HEAP_DEV" -s "$IMAGE_SIZE" -O 1M \
        -m "$MNT" -o "$BACKING_FILE" \
        || { fail "Rename without space" "mkdaxfs failed"; return; }

    # file_2 needs a new entry, target already has one
    echo target > "$MNT/target"
    fill_pool

    if mv "$MNT/file_1.txt" "$MNT/file_2.txt" 2>/dev/null ||
       mv "$MNT/file_3.txt" "$MNT/target" 2>/dev/null; then
        fail "Rename without space" "Rename found space in a full pool"
        return
    fi

    drop_inodes
    if ! cmp "$MNT/file_1.txt" "$SPLIT_SOURCE/file_1.txt" ||
       ! cmp "$MNT/file_2.txt" "$SPLIT_SOURCE/file_2.txt" ||
       ! cmp "$MNT/file_3.txt" "$SPLIT_SOURCE/file_3.txt" ||
       [ "$(cat "$MNT/target")" != target ]; then
        fail "Rename without space" "A file changed or went missing"
        return
    fi

    pass "Failed rename leaves both files alone"
}

test_write_no_space() {
    run_test "Write and splice running out of space keep partial data"

    if [ ! -x "$SCRIPT_DIR/test_splice" ]; then
        skip "test_splice not built"
        return
    fi

    local mode n after
    for mode in enospc-write enospc-splice; do
        ensure_unmounted
        "$MKDAXFS" --empty -H "$HEAP_DEV" -s 16M -O 1M -m "$MNT" \
            || { fail "Write without space" "mkdaxfs failed ($mode)"; return; }

        n=$("$SCRIPT_DIR/test_splice" "$mode" "$MNT/full.bin" 2>&1) \
            || { fail "Write without space" "$mode: $n"; return; }

        drop_inodes
        after=$(stat -c %s "$MNT/full.bin")
        if [ "$after" != "$n" ]; then
            fail "Write without space" \
                 "$mode: size after drop_caches is $after, expected $n"
            return
        fi
    done

    pass "Write and splice running out of space keep partial data"
}

#
# Inspect tests
#

setup_inspect() {
    log ""
    log "DAXFS Inspect Tests"
    log "==================="

    ensure_unmounted

    # Create a split-mode image for inspection
    "$MKDAXFS" -d "$SPLIT_SOURCE" -H "$HEAP_DEV" -s "$IMAGE_SIZE" \
        -m "$MNT" -o "$BACKING_FILE" \
        || die "Failed to create image for inspection"

    # Make some overlay writes so there's something to inspect
    echo "inspect test" > "$MNT/inspect_file.txt" 2>/dev/null || true
    mkdir "$MNT/inspect_dir" 2>/dev/null || true
}

test_inspect_status() {
    run_test "daxfs-inspect status"

    if [ ! -f "$DAXFS_INSPECT" ]; then
        skip "daxfs-inspect not built"
        return
    fi

    local output
    output=$("$DAXFS_INSPECT" status -m "$MNT" 2>&1) || {
        fail "Inspect status" "daxfs-inspect failed"
        return
    }

    # Should show format info
    if ! echo "$output" | grep -q "Magic:"; then
        fail "Inspect status" "No magic field in output"
        return
    fi

    if ! echo "$output" | grep -q "Version:"; then
        fail "Inspect status" "No version field in output"
        return
    fi

    # Should show overlay section
    if ! echo "$output" | grep -q "Overlay:"; then
        fail "Inspect status" "No overlay section"
        return
    fi

    # Should show page cache section
    if ! echo "$output" | grep -q "Page cache:"; then
        fail "Inspect status" "No page cache section"
        return
    fi

    # Should show slot states
    if ! echo "$output" | grep -q "Slot states:"; then
        fail "Inspect status" "No slot states"
        return
    fi

    log_verbose "  Status output:"
    if [ "$VERBOSE" -eq 1 ]; then
        echo "$output" | while read -r line; do
            log_verbose "    $line"
        done
    fi

    pass "daxfs-inspect status"
}

test_inspect_overlay() {
    run_test "daxfs-inspect overlay"

    if [ ! -f "$DAXFS_INSPECT" ]; then
        skip "daxfs-inspect not built"
        return
    fi

    local output
    output=$("$DAXFS_INSPECT" overlay -m "$MNT" 2>&1) || {
        fail "Inspect overlay" "daxfs-inspect overlay failed"
        return
    }

    # Should show header info
    if ! echo "$output" | grep -q "Bucket count:"; then
        fail "Inspect overlay" "No bucket count in output"
        return
    fi

    if ! echo "$output" | grep -q "Pool size:"; then
        fail "Inspect overlay" "No pool size in output"
        return
    fi

    if ! echo "$output" | grep -q "Pool usage:"; then
        fail "Inspect overlay" "No pool usage in output"
        return
    fi

    # Should show bucket utilization
    if ! echo "$output" | grep -q "Bucket utilization:"; then
        fail "Inspect overlay" "No bucket utilization section"
        return
    fi

    # Should show entry types
    if ! echo "$output" | grep -q "Entry types:"; then
        fail "Inspect overlay" "No entry types section"
        return
    fi

    log_verbose "  Overlay output:"
    if [ "$VERBOSE" -eq 1 ]; then
        echo "$output" | while read -r line; do
            log_verbose "    $line"
        done
    fi

    pass "daxfs-inspect overlay"
}

#
# Main
#

parse_args() {
    while getopts "kv" opt; do
        case $opt in
            k) KEEP_ON_FAIL=1 ;;
            v) VERBOSE=1 ;;
            *) echo "Usage: $0 [-k] [-v]"; exit 1 ;;
        esac
    done
}

main() {
    parse_args "$@"

    log "DAXFS Overlay & Page Cache Tests"
    log "================================"

    trap cleanup EXIT

    setup

    # Static image tests (read-only, no overlay)
    log ""
    log "Static Image Tests"
    log "=================="
    test_static_create
    test_static_read
    test_static_readonly
    test_static_overlay
    test_static_overlay_options
    test_static_short_read
    test_static_empty_file
    test_static_zero_size_virtual_file

    # Split mode tests (overlay + pcache)
    setup_split
    test_split_create
    test_split_read_files
    test_split_large_file
    test_split_symlink

    # Overlay write tests (on split-mode mount)
    log ""
    log "Overlay Write Tests"
    log "==================="
    test_overlay_base_times
    test_overlay_create_file
    test_overlay_modify_file
    test_overlay_mkdir
    test_overlay_rename_dir
    test_overlay_unlink
    test_overlay_rmdir
    test_overlay_symlink
    test_overlay_rename
    test_overlay_readdir_recreated
    test_overlay_readdir_changes
    test_overlay_truncate
    test_overlay_sparse_read
    test_overlay_short_write
    test_overlay_splice
    test_overlay_peer_lookups
    test_overlay_extend_base_read
    test_overlay_truncate_zeroes
    test_overlay_truncate_base
    test_overlay_times
    test_overlay_wide_offsets
    test_export_wide_offsets

    # Empty mode tests
    setup_empty
    test_empty_create
    test_empty_key_collision
    test_empty_write
    test_empty_readdir
    test_empty_parallel_create
    test_empty_rename_atomic
    test_empty_revalidate_races
    test_empty_exclusive_names
    test_empty_readdir_changes
    test_readdir_large_base
    test_readdir_no_space
    test_large_dir
    test_mappings
    test_mappings_base
    test_split_only_empty_files
    test_corrupt_directory
    test_rename_no_space
    test_write_no_space

    # Inspect tests
    setup_inspect
    test_inspect_status
    test_inspect_overlay

    # Summary
    log ""
    log "================================"
    log "Tests run:    $TESTS_RUN"
    log "Tests passed: ${GREEN}$TESTS_PASSED${NC}"
    log "Tests failed: ${RED}$TESTS_FAILED${NC}"

    if [ "$TESTS_FAILED" -gt 0 ]; then
        exit 1
    fi
    exit 0
}

main "$@"
