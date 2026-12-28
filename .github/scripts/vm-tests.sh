#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Runs as root inside the CI VM, from the top of the source tree.

uname -a
status=0
tests/test_overlay.sh -v || status=1

# Bad page, oops, warning and soft lockup. Other bits are expected, since
# daxfs is an unsigned out-of-tree module.
tainted=$(cat /proc/sys/kernel/tainted)
if [ $((tainted & (1 << 5 | 1 << 7 | 1 << 9 | 1 << 14))) -ne 0 ]; then
    echo "The kernel reported a problem (tainted: $tainted)"
    status=1
fi

if [ "$status" -ne 0 ]; then
    dmesg | tail -n 200
    exit 1
fi

# The host looks for this line, which a VM that panics never prints.
echo "VM-TESTS-PASSED"
