# SPDX-License-Identifier: GPL-2.0

ifneq ($(KERNELRELEASE),)

obj-m := daxfs.o
daxfs-y := super.o validate.o dax_mem.o tree.o participant.o cache.o host.o \
	   host_vfs.o fill.o takeover.o inode.o dir.o file.o
ccflags-y += -I$(src)/../include

ifdef CRASH_TEST
daxfs-y += ../tests/crash_steps.o
ldflags-y += $(addprefix --wrap=,host_make host_remove host_rename host_link \
	       vfs_fsync)
endif

else

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

endif
