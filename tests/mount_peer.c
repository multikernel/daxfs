// SPDX-License-Identifier: GPL-2.0
/*
 * Mount the region of a daxfs mount a second time.
 *
 * Usage: mount_peer MOUNTPOINT PEER [OPTION[=VALUE]]...
 */
#include "peer.h"

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "Usage: %s MOUNTPOINT PEER [OPTION[=VALUE]]...\n",
			argv[0]);
		return 2;
	}
	mount_peer(argv[1], argv[2], argv + 3, argc - 3);
	return 0;
}
