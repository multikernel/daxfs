#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# DAXFS tests
#
# Usage: sudo ./test_daxfs.sh [-v]
#
# Needs root, the built module, tools and tests, and /dev/dma_heap/system.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
MKDAXFS="$PROJECT_DIR/tools/mkdaxfs"
DAXFS_INSPECT="$PROJECT_DIR/tools/daxfs-inspect"
MODULE="$PROJECT_DIR/daxfs/daxfs.ko"
HEAP_DEV="/dev/dma_heap/system"
SCAN_FILES=3000
PAGE_SIZE=$(getconf PAGESIZE)

VERBOSE=0
TESTS_PASSED=0
TESTS_FAILED=0
MODULE_LOADED_BY_US=0

TEST_DIR=""
SRC=""		# The host directory
MNT=""		# Does the disk I/O
PEER=""		# Another mount of the same region
FLUSH_STEPS=/sys/module/daxfs/parameters/flush_steps

cleanup() {
    local m

    cd /
    exec 3>&- 4>&-
    [ -e "$FLUSH_STEPS" ] && echo -1 > "$FLUSH_STEPS"
    for m in "$TEST_DIR/copy" "$TEST_DIR/disk2" "$PEER" "$MNT" "$TEST_DIR/disk"; do
        umount "$m" 2>/dev/null
    done
    [ -n "$TEST_DIR" ] && rm -rf "$TEST_DIR"
    [ "$MODULE_LOADED_BY_US" = 1 ] && rmmod daxfs 2>/dev/null
}

die() {
    echo "ERROR: $1"
    exit 1
}

setup() {
    [ "$(id -u)" -eq 0 ] || die "Must run as root"
    [ -x "$MKDAXFS" ] && [ -f "$MODULE" ] || die "Run 'make' first"
    [ -x "$SCRIPT_DIR/test_peers" ] || die "Run 'make tests' first"
    [ -e "$HEAP_DEV" ] || die "$HEAP_DEV not found"

    if ! grep -q "^daxfs " /proc/modules; then
        insmod "$MODULE" || die "Failed to load module"
        MODULE_LOADED_BY_US=1
    fi

    TEST_DIR=$(mktemp -d /tmp/daxfs_test.XXXXXX)
    SRC="$TEST_DIR/src"
    MNT="$TEST_DIR/mnt"
    PEER="$TEST_DIR/peer"
    mkdir "$MNT" "$PEER"
}

make_source() {
    local i

    # Nothing else may change the directory while it is mounted
    unmount_all || return 1
    rm -rf "$SRC"
    mkdir -p "$SRC/subdir/deep" "$SRC/scan"
    echo "Hello from the host" > "$SRC/hello.txt"
    echo "Original content" > "$SRC/modify_me.txt"
    echo "nested" > "$SRC/subdir/nested.txt"
    echo "deep" > "$SRC/subdir/deep/file"
    echo "peer" > "$SRC/rv_base.txt"
    ln -s hello.txt "$SRC/link_to_hello"
    : > "$SRC/empty"
    dd if=/dev/urandom of="$SRC/large.bin" bs="$PAGE_SIZE" count=300 status=none
    dd if=/dev/urandom of="$SRC/shortwrite.bin" bs="$PAGE_SIZE" count=1 status=none
    dd if=/dev/urandom of="$SRC/trunc.bin" bs="$PAGE_SIZE" count=4 status=none
    for i in 1 2 3 4; do echo "file $i" > "$SRC/file_$i.txt"; done
    (cd "$SRC/scan" && seq -f "f%g" 0 $((SCAN_FILES - 1)) | xargs touch)
    echo shared > "$SRC/hard1"
    ln "$SRC/hard1" "$SRC/hard2"
    ln "$SRC/hard1" "$SRC/subdir/hard3"
    chmod 4750 "$SRC/file_1.txt"
    chown 12:34 "$SRC/file_2.txt"
}

unmount_all() {
    local m

    for m in "$PEER" "$MNT"; do
        ! mountpoint -q "$m" || umount "$m" || return 1
    done
}

# Usage: mount_region DIRECTORY [MKDAXFS_OPTION]...
mount_region() {
    local src=$1
    shift
    unmount_all || return 1
    "$MKDAXFS" -d "$src" -H "$HEAP_DEV" -m "$MNT" "$@" > "$TEST_DIR/mkdaxfs.log" 2>&1 ||
        { cat "$TEST_DIR/mkdaxfs.log"; return 1; }
}

mount_peer() {
    "$SCRIPT_DIR/mount_peer" "$MNT" "$PEER" "$@"
}

fresh_mounts() {
    make_source && mount_region "$SRC" "$@" && mount_peer
}

# Names, attributes and times of a tree. The size of a directory means nothing.
describe() {
    (cd "$1" && find . -path ./.daxfs -prune -o \
        \( -type d ! -path . -printf '%P %y %m %U:%G %T@\n' \
           -o ! -type d -printf '%P %y %m %U:%G %T@ %s %n %l\n' \) | sort)
}

# The host directory must be the same as the mount after a sync
host_matches() {
    sync -f "$MNT" || { echo "sync failed"; return 1; }
    diff <(describe "$MNT") <(describe "$SRC") | head -20
    [ "${PIPESTATUS[0]}" = 0 ] || { echo "< mount, > host"; return 1; }
    diff -r --no-dereference --exclude=.daxfs "$MNT" "$SRC" ||
        { echo "the host has other data"; return 1; }
}

same() {
    [ "$1" = "$2" ] || { echo "got '$1', expected '$2'"; return 1; }
}

fails_with() {
    local want=$1 out
    shift
    out=$(LC_ALL=C "$@" 2>&1) && { echo "'$*' succeeded"; return 1; }
    [[ "$out" == *"$want"* ]] || { echo "'$*': $out"; return 1; }
}

drop_inodes() {
    sync
    echo 2 > /proc/sys/vm/drop_caches
}

# Usage: check DESCRIPTION COMMAND [ARGUMENT]...
#
# The command runs in this shell, so that it can mount and keep files open
check() {
    local what=$1 log="$TEST_DIR/log"
    shift
    if "$@" > "$log" 2>&1; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        echo "PASS: $what"
        [ "$VERBOSE" = 0 ] || sed 's/^/      /' "$log"
    else
        TESTS_FAILED=$((TESTS_FAILED + 1))
        echo "FAIL: $what"
        tail -n 30 "$log" | sed 's/^/      /'
    fi
}

#
# One mount
#

t_reads_host() {
    diff -r --no-dereference --exclude=.daxfs "$SRC" "$MNT" &&
        diff <(describe "$SRC") <(describe "$MNT")
}

t_changes_reach_host() {
    echo more >> "$MNT/modify_me.txt" &&
        echo new > "$MNT/new.txt" &&
        mkdir -p "$MNT/a/b/c" && echo x > "$MNT/a/b/c/x" &&
        ln -s ../new.txt "$MNT/a/link" &&
        rm "$MNT/hello.txt" "$MNT/link_to_hello" &&
        mv "$MNT/file_3.txt" "$MNT/subdir/moved.txt" &&
        mv "$MNT/file_4.txt" "$MNT/file_1.txt" &&
        rm -r "$MNT/subdir/deep" &&
        chmod 600 "$MNT/new.txt" && chown 5:6 "$MNT/new.txt" &&
        touch -d "2001-02-03 04:05:06.123456789" "$MNT/new.txt" "$MNT/a" &&
        truncate -s 100000 "$MNT/empty" || return 1
    same "$(cat "$MNT/modify_me.txt")" $'Original content\nmore' && host_matches
}

t_names_reused() {
    rm "$MNT/new.txt" && mkdir "$MNT/new.txt" && echo y > "$MNT/new.txt/y" &&
        rm -r "$MNT/a" && echo file > "$MNT/a" && host_matches &&
        rm -r "$MNT/new.txt" && echo again > "$MNT/new.txt" &&
        rm "$MNT/a" && mkdir "$MNT/a" && host_matches
}

# Swapping names needs room in the stage directory on the way
t_swap_names() {
    echo 1 > "$MNT/swap1" && echo 2 > "$MNT/swap2" && sync -f "$MNT" &&
        mv "$MNT/swap1" "$MNT/swap" && mv "$MNT/swap2" "$MNT/swap1" &&
        mv "$MNT/swap" "$MNT/swap2" || return 1
    same "$(cat "$MNT/swap1" "$MNT/swap2")" $'2\n1' && host_matches
}

# Each file has to wait for the next one to leave
t_rotate_names() {
    local i round

    for i in 1 2 3 4 5; do echo "log $i" > "$MNT/log.$i" || return 1; done
    for round in 1 2 3; do
        sync -f "$MNT" || return 1
        for i in 4 3 2 1; do
            mv "$MNT/log.$i" "$MNT/log.$((i + 1))" || return 1
        done
        echo "round $round" > "$MNT/log.1" && host_matches || return 1
    done
    same "$(cat "$MNT"/log.?)" $'round 3\nround 2\nround 1\nlog 1\nlog 2'
}

t_atomic_replace() {
    local i

    for i in $(seq 20); do
        echo "version $i" > "$MNT/ckpt.tmp" && sync "$MNT/ckpt.tmp" &&
            mv "$MNT/ckpt.tmp" "$MNT/ckpt" && sync -f "$MNT" &&
            same "$(cat "$SRC/ckpt")" "version $i" || return 1
    done
}

# A flush that runs meanwhile must not give the name to a file without its end
t_replace_during_flush() {
    local i syncer writer seen ret=0

    echo "begin end" > "$MNT/conf" && sync -f "$MNT" || return 1
    while :; do sync -f "$MNT"; done &
    syncer=$!
    for i in $(seq 2000); do
        printf "begin " > "$MNT/conf.tmp" && echo end >> "$MNT/conf.tmp" &&
            mv "$MNT/conf.tmp" "$MNT/conf" || exit 1
    done &
    writer=$!
    while kill -0 $writer 2>/dev/null; do
        seen=$(< "$SRC/conf")
        same "$seen" "begin end" || { ret=1; break; }
    done
    wait $writer || ret=1
    kill $syncer
    wait $syncer 2>/dev/null
    [ $ret = 0 ] && host_matches
}

t_unlinked_open() {
    echo before > "$MNT/open" && sync -f "$MNT" && exec 3<> "$MNT/open" &&
        rm "$MNT/open" && sync -f "$MNT" || return 1
    [ ! -e "$SRC/open" ] || { echo "still on the host"; return 1; }
    echo 3 > /proc/sys/vm/drop_caches
    same "$(cat <&3)" before && echo after >&3 && sync -f "$MNT" || return 1
    exec 3>&-
    sync -f "$MNT" && same "$(ls -A "$SRC/.daxfs")" ""
}

t_inodes_reused() {
    local i

    for i in $(seq 40); do
        (cd "$MNT" && seq -f "churn%g" 200 | xargs touch &&
            seq -f "churn%g" 200 | xargs rm) ||
            { echo "round $i"; return 1; }
    done
    # Deleted inodes must not take the space of new names
    (cd "$MNT" && seq -f "name%g" 500 | xargs touch) || return 1
    echo data > "$MNT/churn1" && same "$(cat "$MNT/churn1")" data && host_matches
}

# Each name is used once, and there is not enough room for all of them
t_names_reclaimed() {
    local i m bad="$TEST_DIR/bad"

    rm -f "$bad"
    mkdir "$MNT/busy" || return 1
    while [ -d "$PEER/busy" ]; do
        ls "$PEER/scan" | grep '^f' | sort | uniq | wc -l
        ls "$PEER/scan" | grep -c '^f'
    done | grep -vx "$SCAN_FILES" > "$bad" &
    for i in $(seq 20); do
        m=$MNT
        [ $((i % 2)) = 0 ] || m=$PEER
        (cd "$m" && mkdir "dir$i" &&
            seq -f "scan/u$i-%g" 200 | xargs touch &&
            seq -f "dir$i/u%g" 200 | xargs touch &&
            seq -f "scan/u$i-%g" 200 | xargs rm && rm -r "dir$i") ||
            { echo "round $i"; rmdir "$MNT/busy"; wait; return 1; }
    done
    rmdir "$MNT/busy"
    wait
    [ ! -s "$bad" ] || { echo "files listed:"; head "$bad"; return 1; }
    host_matches
}

t_hard_links() {
    same "$(stat -c %h "$MNT/hard1")" 3 || return 1
    echo changed > "$MNT/hard1" &&
        same "$(cat "$MNT/subdir/hard3")" changed && host_matches &&
        rm "$MNT/hard1" && same "$(stat -c %h "$MNT/hard2")" 2 &&
        echo again >> "$MNT/hard2" && host_matches || return 1
    fails_with "cross-device" ln "$MNT/hard2" "$MNT/hard4" ||
        fails_with "not permitted" ln "$MNT/hard2" "$MNT/hard4" || return 1
    mv "$MNT/hard2" "$MNT/hard5" && same "$(stat -c %h "$MNT/subdir/hard3")" 1 &&
        rm "$MNT/subdir/hard3" && host_matches
}

t_move_directory() {
    mkdir -p "$MNT/dir/sub" && echo x > "$MNT/dir/sub/x" &&
        mv "$MNT/dir" "$MNT/dir2" && same "$(cat "$MNT/dir2/sub/x")" x &&
        host_matches
}

t_refused() {
    fails_with "not permitted" mkdir "$MNT/.daxfs" &&
        fails_with "not permitted" mknod "$MNT/null" c 1 3
}

t_long_names() {
    local max long

    max=$(printf 'n%.0s' {1..255})
    long=${max}n
    echo x > "$MNT/$max" && [ "$(cat "$MNT/$max")" = x ] || return 1
    fails_with "too long" touch "$MNT/$long" &&
        fails_with "too long" mkdir "$MNT/$long" &&
        fails_with "too long" ln -s x "$MNT/$long" &&
        fails_with "too long" mv -T "$MNT/$max" "$MNT/$long" &&
        fails_with "too long" stat "$MNT/$long" && rm "$MNT/$max"
}

t_readdir_recreated() {
    local d="$MNT/scan"

    rm "$d/f0" "$d/f1" "$d/f2" && echo new > "$d/f0" && mkdir "$d/f1" &&
        echo new > "$d/tmp" && mv "$d/tmp" "$d/f3" || return 1
    same "$(ls "$d" | grep -xE 'f[0-3]|tmp' | tr '\n' ' ')" "f0 f1 f3 " &&
        same "$(ls -i "$d" | awk '$2 == "f3" { print $1 }')" \
             "$(stat -c %i "$d/f3")" && rmdir "$d/f1"
}

t_sparse() {
    local f ref="$TEST_DIR/sparse.ref"

    for f in "$MNT/sparse" "$ref"; do
        truncate -s $((PAGE_SIZE * 3)) "$f" &&
            printf x | dd of="$f" bs=1 seek=$((PAGE_SIZE + 7)) conv=notrunc status=none ||
            return 1
    done
    cmp "$MNT/sparse" "$ref" && host_matches
}

t_truncate() {
    local f="$MNT/trunc-stale" ref="$TEST_DIR/trunc.ref"
    local size=$((PAGE_SIZE * 4)) cut=$((PAGE_SIZE + 100))

    printf 'BBBBBBBBBBBBBBBB' > "$f" && truncate -s 4 "$f" &&
        printf x | dd of="$f" bs=1 seek=65536 conv=notrunc status=none || return 1
    same "$(head -c 65536 "$f" | tr -d '\0')" BBBB || return 1

    # Data of the host file that nobody has read yet must not come back
    head -c $cut "$SRC/trunc.bin" > "$ref" && truncate -s $cut "$MNT/trunc.bin" &&
        truncate -s $size "$MNT/trunc.bin" "$ref" &&
        cmp "$MNT/trunc.bin" "$ref" && host_matches &&
        drop_inodes && cmp "$MNT/trunc.bin" "$ref"
}

t_wide_offsets() {
    local f="$MNT/wide" page=1048576

    printf LOW > "$f" &&
        printf HIGH | dd of="$f" bs="$PAGE_SIZE" seek=$page conv=notrunc status=none ||
        return 1
    same "$(head -c 3 "$f")" LOW &&
        same "$(dd if="$f" bs="$PAGE_SIZE" skip=$page status=none)" HIGH &&
        truncate -s $((PAGE_SIZE * 1073000000)) "$f" && truncate -s 3 "$f" &&
        truncate -s $((PAGE_SIZE * page + 4)) "$f" || return 1
    same "$(head -c 3 "$f")" LOW &&
        same "$(dd if="$f" bs="$PAGE_SIZE" skip=$page status=none | tr -d '\0')" "" &&
        fails_with "too large" truncate -s $((PAGE_SIZE * 1073741824 + 1)) "$f"
}

t_times() {
    local f before when="2001-02-03 04:05:06.123456789 +0000"

    mkdir "$MNT/times" && echo x > "$MNT/times/f" &&
        touch -h -d "$when" "$MNT/times/f" "$MNT/times" "$MNT/link_to_hello" ||
        return 1
    drop_inodes
    for f in times/f times link_to_hello; do
        same "$(TZ=UTC stat -c %y "$MNT/$f")" "$when" || return 1
    done
    before=$(date +%s)
    echo y >> "$MNT/times/f" && touch "$MNT/times/new" && drop_inodes
    for f in times/f times; do
        [ "$(stat -c %Y "$MNT/$f")" -ge "$before" ] ||
            { echo "$f was not updated"; return 1; }
    done
}

t_small_cache() {
    local big="$TEST_DIR/big"

    dd if=/dev/urandom of="$big" bs=1M count=48 status=none &&
        cp "$big" "$SRC/big" && mount_region "$SRC" -s 8M || return 1
    "$SCRIPT_DIR/test_evict" "$MNT/large.bin" "$MNT/big" &&
        cmp "$big" "$MNT/big" && cp "$big" "$MNT/copy" && cmp "$big" "$MNT/copy" &&
        cmp "$big" "$MNT/big" && host_matches &&
        "$SCRIPT_DIR/test_mmap" "$MNT" large.bin
}

# Pages that are evicted although there is room elsewhere are read again and again
t_default_size() {
    local src="$TEST_DIR/many" pages valid

    mkdir -p "$src" && dd if=/dev/zero of="$src/big" bs=1M count=64 status=none &&
        head -c $((4000 * PAGE_SIZE)) /dev/zero | split -a 4 -b "$PAGE_SIZE" - "$src/small." &&
        mount_region "$src" && cat "$MNT"/* > /dev/null || return 1
    pages=$(($(cat "$src"/* | wc -c) / PAGE_SIZE))
    valid=$("$DAXFS_INSPECT" status -m "$MNT" | awk '$1 == "valid" { print $2 }')
    unmount_all && rm -rf "$src"
    echo "$valid of $pages pages are cached"
    [ "$valid" -ge $((pages * 995 / 1000)) ]
}

t_remount() {
    echo kept > "$MNT/kept" && unmount_all || return 1
    [ ! -e "$SRC/.daxfs" ] || { echo ".daxfs was left behind"; return 1; }
    mount_region "$SRC" && same "$(cat "$MNT/kept")" kept && t_reads_host
}

t_mkdaxfs() {
    local src="$TEST_DIR/odd"

    mkdir -p "$src/.daxfs" "$src/mnt" && touch "$src/.daxfs/left" "$src/file" &&
        mkfifo "$src/fifo" && mount -t tmpfs tmpfs "$src/mnt" &&
        mount_region "$src"
    local ret=$?
    umount "$src/mnt"
    [ $ret = 0 ] || return 1
    grep -q "left" "$TEST_DIR/mkdaxfs.log" && grep -q "special" "$TEST_DIR/mkdaxfs.log" &&
        grep -q "mount point" "$TEST_DIR/mkdaxfs.log" || { cat "$TEST_DIR/mkdaxfs.log"; return 1; }
    same "$(ls -A "$MNT")" file && echo data > "$MNT/file" && sync -f "$MNT" &&
        same "$(cat "$src/file")" data || return 1
    fails_with "too small" "$MKDAXFS" -d "$src" -H "$HEAP_DEV" -m "$MNT" -s 100K &&
        fails_with "more than" "$MKDAXFS" -d "$SRC" -H "$HEAP_DEV" -m "$MNT" -i 10 &&
        fails_with "needs -m" "$MKDAXFS" -d "$SRC" -H "$HEAP_DEV" &&
        fails_with "only goes with" "$MKDAXFS" -d "$SRC" -D /dev/null -m "$MNT"
}

t_large_dir() {
    mkdir -p "$TEST_DIR/empty" &&
        mount_region "$TEST_DIR/empty" -s 512M -i 700000 &&
        "$SCRIPT_DIR/test_large_dir" "$MNT"
}

# What a path of the region must not lead to, even to the right file
t_host_paths() {
    local ret=0

    make_source && mount_region "$SRC" || return 1
    mv "$SRC/hello.txt" "$SRC/moved" && mkfifo "$SRC/hello.txt" || return 1
    fails_with "error" timeout 10 cat "$MNT/hello.txt" ||
        { echo "opened a FIFO"; ret=1; }

    mount --bind "$SRC/subdir/deep" "$SRC/subdir/deep" || return 1
    fails_with "error" timeout 10 cat "$MNT/subdir/deep/file" ||
        { echo "followed a mount"; ret=1; }
    umount "$SRC/subdir/deep" || return 1

    mv "$SRC/subdir" "$SRC/moved_dir" && ln -s moved_dir "$SRC/subdir" ||
        return 1
    fails_with "error" timeout 10 cat "$MNT/subdir/nested.txt" ||
        { echo "followed a symlink"; ret=1; }
    unmount_all && return $ret
}

t_corrupt() {
    unmount_all && timeout 60 "$SCRIPT_DIR/test_corrupt" "$HEAP_DEV" "$MNT"
}

#
# Two mounts
#

t_peer_sees() {
    echo one > "$MNT/seen" && same "$(cat "$PEER/seen")" one &&
        echo two >> "$PEER/seen" && same "$(cat "$MNT/seen")" $'one\ntwo' &&
        chmod 640 "$PEER/seen" && same "$(stat -c %a "$MNT/seen")" 640 &&
        truncate -s 3 "$MNT/seen" && same "$(cat "$PEER/seen")" one &&
        rm "$PEER/seen" && [ ! -e "$MNT/seen" ] && host_matches
}

t_peer_keeps_open() {
    echo mine > "$PEER/held" && exec 3< "$PEER/held" && rm "$MNT/held" &&
        sync -f "$MNT" && sync -f "$MNT" && same "$(cat <&3)" mine || return 1
    exec 3<&-
    # The peer only notices every few seconds that the name is gone
    for _ in $(seq 15); do
        sync -f "$MNT"
        [ -n "$(ls -A "$SRC/.daxfs")" ] || return 0
        sleep 1
    done
    echo "still in .daxfs"
    return 1
}

# The file that is replaced is open, so the host has to keep it elsewhere
t_replace_open() {
    local i writer ret=0

    echo old > "$MNT/used" && sync -f "$MNT" || return 1
    for i in $(seq 200); do
        exec 3< "$PEER/used" && echo "new $i" > "$MNT/used.tmp" &&
            mv "$MNT/used.tmp" "$MNT/used" && sync -f "$MNT" || exit 1
    done &
    writer=$!
    while kill -0 $writer 2>/dev/null; do
        [ -e "$SRC/used" ] || { echo "no file on the host"; ret=1; break; }
    done
    wait $writer || ret=1
    [ $ret = 0 ] && host_matches
}

t_peers_race() {
    "$SCRIPT_DIR/test_peers" "$MNT" "$PEER" && host_matches
}

peer_id() {
    "$DAXFS_INSPECT" status -m "$MNT" |
        sed -n '/disk I\/O/d; s/^ *[0-9]*: id \(0x[0-9a-f]*\),.*/\1/p'
}

t_inspect() {
    local out

    out=$("$DAXFS_INSPECT" status -m "$MNT") || return 1
    echo "$out"
    same "$(grep -c ': id 0x' <<< "$out")" 2 && grep -q "disk I/O" <<< "$out" &&
        grep -q "Page cache:" <<< "$out" || return 1
    "$DAXFS_INSPECT" tree -m "$MNT"
}

t_declare_dead() {
    echo data > "$PEER/locked" && exec 3< "$PEER/locked" && flock -x 3 &&
        exec 4< "$MNT/locked" || return 1
    ! flock -n -x 4 || { echo "flock does not hold"; return 1; }
    "$DAXFS_INSPECT" declare-dead "$(peer_id)" -m "$MNT" && flock -n -x 4 ||
        return 1
    fails_with "error" cat "$PEER/locked" &&
        fails_with "error" touch "$PEER/too_late" || return 1
    exec 3<&- 4<&-
    umount "$PEER" && same "$(cat "$MNT/locked")" data && mount_peer &&
        same "$(cat "$PEER/locked")" data && host_matches
}

t_take_over() {
    umount "$MNT" && echo later > "$PEER/later" || return 1
    fails_with "error" sync -f "$PEER" &&
        mount -o "remount,export=$SRC" "$PEER" && sync -f "$PEER" &&
        same "$(cat "$SRC/later")" later &&
        cmp "$PEER/large.bin" "$SRC/large.bin" || return 1
    "$SCRIPT_DIR/mount_peer" "$PEER" "$MNT" && host_matches
}

# The others count as dead, like after a reboot that left the memory alone
t_recover() {
    echo unwritten > "$MNT/unwritten" && mkdir -p "$TEST_DIR/new" &&
        "$SCRIPT_DIR/mount_peer" "$MNT" "$TEST_DIR/new" recover "export=$SRC" ||
        return 1
    fails_with "error" touch "$MNT/too_late"
    local ret=$?
    unmount_all && [ $ret = 0 ] && same "$(cat "$TEST_DIR/new/unwritten")" unwritten &&
        sync -f "$TEST_DIR/new" && same "$(cat "$SRC/unwritten")" unwritten
    ret=$?
    umount "$TEST_DIR/new" && return $ret
}

# What a flush has to do in many steps
change_everything() {
    echo new > replaced.tmp && mv replaced.tmp replaced &&
        mv moved dir/moved && mv log.2 log.3 && mv log.1 log.2 &&
        echo "log new" > log.1 && mv a t && mv b a && mv t b &&
        rm gone && rm -r olddir && rm file && mkdir file && echo z > file/z &&
        mkdir -p new/newer && echo deep > new/newer/f && ln -s replaced link &&
        echo more >> big && cp big big2 && rm hard1
}

# Usage: recover_copy DISK_IMAGE DISK MOUNTPOINT
#
# Recover from what a crash would leave now: the region, and what the host
# filesystem has sent to the disk
recover_copy() {
    local image=$1 disk=$2 copy=$3 ret=0

    cp "$image" "$image.copy" && mount -o loop "$image.copy" "$disk" || return 1
    "$SCRIPT_DIR/mount_copy" "$HEAP_DEV" "$MNT" "$copy" recover || return 1
    # Names may change before someone takes over the disk I/O
    mv "$copy/log.3" "$copy/later" &&
        mount -o "remount,export=$disk/src" "$copy" &&
        sync -f "$copy" && mv "$copy/later" "$copy/log.3" &&
        diff -r --no-dereference --exclude=.daxfs "$MNT" "$copy" &&
        MNT=$copy SRC=$disk/src host_matches || ret=1
    umount "$copy" || return 1
    [ ! -e "$disk/src/.daxfs" ] || { ls -l "$disk/src/.daxfs"; ret=1; }
    umount "$disk" && return $ret
}

t_crash_in_flush() {
    local disk="$TEST_DIR/disk" syncer step=0 ret=0

    unmount_all && mkdir -p "$disk" "$TEST_DIR/disk2" "$TEST_DIR/copy" &&
        truncate -s 32M "$disk.img" && mkfs.ext4 -q -F "$disk.img" &&
        mount -o loop,commit=600 "$disk.img" "$disk" &&
        mkdir -p "$disk/src/dir" "$disk/src/olddir/sub" || return 1
    (cd "$disk/src" && for i in replaced moved log.1 log.2 log.3 a b gone file \
        olddir/x olddir/sub/y hard1; do echo "old $i" > "$i" || exit 1; done &&
        ln hard1 hard2 && head -c 300000 /dev/urandom > big) &&
        sync -f "$disk" && mount_region "$disk/src" -s 32M -i 4000 &&
        sync -f "$MNT" && exec 3< "$MNT/replaced" || return 1

    # Reading from the host can wait for the flush, which will be stopped
    find "$MNT" -type f -exec cat {} + > /dev/null
    echo 1 > "$FLUSH_STEPS"
    (cd "$MNT" && change_everything) || ret=1
    sync -f "$MNT" &
    syncer=$!
    while [ $ret = 0 ] && kill -0 $syncer 2>/dev/null; do
        [ "$(< "$FLUSH_STEPS")" = 0 ] || { sleep 0.005; continue; }
        step=$((step + 1))
        recover_copy "$disk.img" "$TEST_DIR/disk2" "$TEST_DIR/copy" ||
            { echo "after step $step"; ret=1; }
        echo 1 > "$FLUSH_STEPS"
    done
    echo -1 > "$FLUSH_STEPS"
    wait $syncer || ret=1
    exec 3<&-
    echo "$step steps"
    [ $ret = 0 ] && [ $step -gt 20 ] && SRC=$disk/src host_matches || ret=1
    unmount_all && umount "$disk" && return $ret
}

main() {
    [ "$1" = -v ] && VERBOSE=1
    trap cleanup EXIT
    setup

    make_source
    check "Create a region" mount_region "$SRC"
    check "The mount shows the host directory" t_reads_host
    check "Changes reach the host" t_changes_reach_host
    check "Names are used again for something else" t_names_reused
    check "Files swap their names" t_swap_names
    check "Files move up one name each" t_rotate_names
    check "Replacing a file reaches the host in one step" t_atomic_replace
    check "A file is complete when it replaces another on the host" \
        t_replace_during_flush
    check "A deleted file works until it is closed" t_unlinked_open
    check "Hard links that came with the directory" t_hard_links
    check "mv copies a directory" t_move_directory
    check "Special files and .daxfs are refused" t_refused
    check "Names that are too long are refused" t_long_names

    make_source
    check "Create a region with few inodes" mount_region "$SRC" -s 32M -i 4000
    check "Inodes of deleted files are used again" t_inodes_reused

    check "Mount a region with few names twice" fresh_mounts -s 32M -i 4000
    check "Names of deleted files are used again" t_names_reclaimed

    check "Mount twice" fresh_mounts -s 128M
    check "A failed write leaves the rest of the page alone" \
        "$SCRIPT_DIR/test_short_write" "$MNT/shortwrite.bin"
    check "Recreated files are listed once" t_readdir_recreated
    check "Scan of a directory while it changes" \
        "$SCRIPT_DIR/test_readdir" "$MNT/scan" $SCAN_FILES
    check "Holes read as zeros" t_sparse
    check "Truncate discards data" t_truncate
    check "File offsets past page 1M" t_wide_offsets
    # Comparing it with the host would take forever
    rm -f "$MNT/wide"
    check "Times" t_times
    check "splice and sendfile" "$SCRIPT_DIR/test_splice" "$MNT"
    check "Memory mappings" "$SCRIPT_DIR/test_mmap" "$MNT" large.bin "$PEER"

    check "Both mounts see changes at once" t_peer_sees
    check "A file that the other mount deletes stays while it is open" \
        t_peer_keeps_open
    check "A file that is in use is replaced on the host in one step" \
        t_replace_open
    check "Two mounts change the same files" t_peers_race
    check "Cached lookups are checked again" \
        "$SCRIPT_DIR/test_revalidate" peer "$MNT" rv_base.txt
    check "stat() during creates" \
        "$SCRIPT_DIR/test_revalidate" create-race "$MNT"
    check "Lookups while other names in the directory change" \
        "$SCRIPT_DIR/test_revalidate" sibling-race "$MNT"
    check "Two mounts that race for a name cannot both get it" \
        "$SCRIPT_DIR/test_revalidate" exclusive "$MNT"
    check "A replaced file never lacks its name" \
        "$SCRIPT_DIR/test_rename" "$MNT"
    check "The host has it all" host_matches

    check "daxfs-inspect" t_inspect
    check "A dead participant loses its locks" t_declare_dead
    check "Another mount takes over the disk I/O" t_take_over
    check "Recovery after all participants are gone" t_recover

    make_source
    check "Files larger than the cache" t_small_cache
    check "Unmount and create the region again" t_remount
    check "The default region has room for all files" t_default_size
    check "mkdaxfs copes with odd directories" t_mkdaxfs
    check "A file is found after a million names came and went" t_large_dir
    check "Corrupt regions" t_corrupt
    check "Mounts, symlinks and special files on the host are not followed" \
        t_host_paths
    if [ -e "$FLUSH_STEPS" ]; then
        check "A crash at any step of a flush loses nothing" t_crash_in_flush
    else
        echo "SKIP: Crashes, which need a module from 'make CRASH_TEST=1'"
    fi
    check "Unmount" unmount_all

    echo
    echo "$TESTS_PASSED passed, $TESTS_FAILED failed"
    [ "$TESTS_FAILED" = 0 ]
}

main "$@"
