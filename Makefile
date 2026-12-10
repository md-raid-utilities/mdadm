#
# mdadm - manage Linux "md" devices aka RAID arrays.
#
# Copyright (C) 2001-2002 Neil Brown <neilb@cse.unsw.edu.au>
# Copyright (C) 2013 Neil Brown <neilb@suse.de>
#
#
#    This program is free software; you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation; either version 2 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program; if not, write to the Free Software
#    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
#
#    Author: Neil Brown
#    Email: <neilb@cse.unsw.edu.au>
#    Paper: Neil Brown
#           School of Computer Science and Engineering
#           The University of New South Wales
#           Sydney, 2052
#           Australia
#

# define "CXFLAGS" to give extra flags to CC.
# e.g.  make CXFLAGS=-O to optimise
CXFLAGS ?=-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE

ifdef COVERITY
COVERITY_FLAGS=-include coverity-gcc-hack.h
endif

ifeq ($(origin CC),default)
CC := $(CROSS_COMPILE)gcc
endif
CXFLAGS ?= -ggdb
CWFLAGS ?= -Wall -Werror -Wstrict-prototypes -Wextra -Wno-unused-parameter -Wformat -Wformat-security -Werror=format-security -fstack-protector-strong -fPIE -Warray-bounds
ifdef WARN_UNUSED
CWFLAGS += -Wp -O3
endif

ifeq ($(origin FALLTHROUGH), undefined)
	FALLTHROUGH := $(shell $(CC) -Q --help=warnings 2>&1 | grep "implicit-fallthrough" | wc -l)
	ifneq "$(FALLTHROUGH)"  "0"
	CWFLAGS += -Wimplicit-fallthrough=0
	endif
endif

ifeq ($(origin FORMATOVERFLOW), undefined)
	FORMATOVERFLOW := $(shell $(CC) -Q --help=warnings 2>&1 | grep "format-overflow" | wc -l)
	ifneq "$(FORMATOVERFLOW)"  "0"
	CWFLAGS += -Wformat-overflow
	endif
endif

ifeq ($(origin STRINGOPOVERFLOW), undefined)
	STRINGOPOVERFLOW := $(shell $(CC) -Q --help=warnings 2>&1 | grep "stringop-overflow" | wc -l)
	ifneq "$(STRINGOPOVERFLOW)"  "0"
	CWFLAGS += -Wstringop-overflow
	endif
endif

ifeq ($(origin NOSTRICTOVERFLOW), undefined)
	NOSTRICTOVERFLOW := $(shell $(CC) -Q --help=warning 2>&1 | grep "strict-overflow" | wc -l)
	ifneq "$(NOSTRICTOVERFLOW)"  "0"
	CWFLAGS += -fno-strict-overflow
	endif
endif

ifeq ($(origin NODELETENULLPOINTER), undefined)
	NODELETENULLPOINTER := $(shell $(CC) -Q --help=optimizers 2>&1 | grep "delete-null-pointer-checks" | wc -l)
	ifneq "$(NODELETENULLPOINTER)"  "0"
	CWFLAGS += -fno-delete-null-pointer-checks
	endif
endif

ifeq ($(origin WRAPV), undefined)
	WRAPV := $(shell $(CC) -Q --help=optimizers 2>&1 | grep "wrapv" | wc -l)
	ifneq "$(WRAPV)"  "0"
	CWFLAGS += -fwrapv
	endif
endif

ifdef DEBIAN
CPPFLAGS += -DDEBIAN
endif
ifdef DEFAULT_OLD_METADATA
 CPPFLAGS += -DDEFAULT_OLD_METADATA
 DEFAULT_METADATA=0.90
else
 DEFAULT_METADATA=1.2
endif
CPPFLAGS += -DBINDIR=\"$(BINDIR)\"

PKG_CONFIG ?= pkg-config

SYSCONFDIR = /etc
CONFFILE = $(SYSCONFDIR)/mdadm.conf
CONFFILE2 = $(SYSCONFDIR)/mdadm/mdadm.conf
MAILCMD =/usr/sbin/sendmail -t
CONFFILEFLAGS = -DCONFFILE=\"$(CONFFILE)\" -DCONFFILE2=\"$(CONFFILE2)\"
# Both MAP_DIR and MDMON_DIR should be somewhere that persists across the
# pivotroot from early boot to late boot.
# /run is best, but for distros that don't support that.
# /dev can work, in which case you probably want /dev/.mdadm
RUN_DIR=/run/mdadm
CHECK_RUN_DIR=1
MAP_DIR=$(RUN_DIR)
MAP_FILE = map
MAP_PATH = $(MAP_DIR)/$(MAP_FILE)
# Reshape backup file links must survive a reboot.
BACKUP_DIR = /var/lib/mdadm
MDMON_DIR = $(RUN_DIR)
# place for autoreplace cookies
FAILED_SLOTS_DIR = $(RUN_DIR)/failed-slots
SYSTEMD_DIR=/lib/systemd/system
LIB_DIR=/usr/libexec/mdadm
TESTSDIR = $(MISCDIR)/testsuite
TESTSEXECDIR = $(LIB_DIR)/testsuite

COROSYNC:=$(shell $(PKG_CONFIG) --exists corosync || echo -DNO_COROSYNC)
DLM:=$(shell $(PKG_CONFIG) --exists libdlm || echo -DNO_DLM)

DIRFLAGS = -DMAP_DIR=\"$(MAP_DIR)\" -DMAP_FILE=\"$(MAP_FILE)\"
DIRFLAGS += -DBACKUP_DIR=\"$(BACKUP_DIR)\"
DIRFLAGS += -DMDMON_DIR=\"$(MDMON_DIR)\"
DIRFLAGS += -DFAILED_SLOTS_DIR=\"$(FAILED_SLOTS_DIR)\"
CFLAGS = $(CWFLAGS) $(CXFLAGS) -DSendmail=\""$(MAILCMD)"\" $(CONFFILEFLAGS) $(DIRFLAGS) $(COROSYNC) $(DLM)

VERSION = $(shell [ -d .git ] && git describe HEAD | sed 's/mdadm-//')
VERS_DATE = $(shell [ -d .git ] && date --iso-8601 --date="`git log -n1 --format=format:%cd --date=iso --date=short`")
DVERS = $(if $(VERSION),-DVERSION=\"$(VERSION)\",)
DDATE = $(if $(VERS_DATE),-DVERS_DATE="\"$(VERS_DATE)\"",)
DEXTRAVERSION = $(if $(EXTRAVERSION),-DEXTRAVERSION="\" - $(EXTRAVERSION)\"",)
CFLAGS += $(DVERS) $(DDATE) $(DEXTRAVERSION)

# The glibc TLS ABI requires applications that call clone(2) to set up
# TLS data structures, use pthreads until mdmon implements this support
USE_PTHREADS = 1
ifdef USE_PTHREADS
CFLAGS += -DUSE_PTHREADS
MON_LDFLAGS += -pthread
endif

LDFLAGS ?= -pie -Wl,-z,now,-z,noexecstack

LDLIBS = -ldl

# To explicitly disable libudev, set -DNO_LIBUDEV in CXFLAGS
ifeq (, $(findstring -DNO_LIBUDEV,  $(CXFLAGS)))
	LDLIBS += -ludev
endif

INSTALL = /usr/bin/install
DESTDIR =
BINDIR  = /sbin
MANDIR  = /usr/share/man
MAN4DIR = $(MANDIR)/man4
MAN5DIR = $(MANDIR)/man5
MAN8DIR = $(MANDIR)/man8
MISCDIR = /usr/share/mdadm

UDEVDIR := $(shell $(PKG_CONFIG) --variable=udevdir udev 2>/dev/null)
ifndef UDEVDIR
 UDEVDIR = /lib/udev
endif

OBJS = mdadm.o config.o policy.o mdstat.o  ReadMe.o uuid.o util.o maps.o lib.o udev.o \
       Manage.o Assemble.o Build.o \
       Create.o Detail.o Examine.o Grow.o mdmonitor.o dlink.o Kill.o Query.o \
       Incremental.o Dump.o \
       mddev.o super0.o super1.o super-ddf.o super-intel.o bitmap.o \
       super-mbr.o super-gpt.o \
       restripe.o sysfs.o sha1.o mapfile.o crc32.o msg.o xmalloc.o \
       platform-intel.o probe_roms.o crc32c.o drive_encryption.o

CHECK_OBJS = restripe.o uuid.o sysfs.o maps.o lib.o xmalloc.o dlink.o

SRCS =  $(patsubst %.o,%.c,$(OBJS))

INCL = mdadm.h part.h bitmap.h

MON_OBJS = mdmon.o monitor.o managemon.o uuid.o util.o maps.o mdstat.o sysfs.o config.o mapfile.o mddev.o\
	policy.o lib.o udev.o \
	Kill.o dlink.o ReadMe.o super-intel.o \
	super-mbr.o super-gpt.o \
	super-ddf.o sha1.o crc32.o msg.o bitmap.o xmalloc.o \
	platform-intel.o probe_roms.o crc32c.o drive_encryption.o

MON_SRCS = $(patsubst %.o,%.c,$(MON_OBJS))

GEN_UDEV_RULES = 63-md-raid-arrays.rules 64-md-raid-assembly.rules \
		69-md-clustered-confirm-device.rules
UDEV_RULES = 01-md-raid-creating.rules $(GEN_UDEV_RULES)
GEN_SYSTEMD_UNITS = mdmon@.service mdmonitor.service mdadm-last-resort@.service \
		mdadm-grow-continue@.service mdcheck_start.service \
		mdcheck_continue.service mdmonitor-oneshot.service
SYSTEMD_TIMERS = mdadm-last-resort@.timer mdcheck_start.timer \
		mdcheck_continue.timer mdmonitor-oneshot.timer
SYSTEMD_UNITS = $(GEN_SYSTEMD_UNITS) $(SYSTEMD_TIMERS)

GEN_MANPAGES = mdadm.8 mdadm.conf.5
MANPAGES = $(GEN_MANPAGES) md.4 mdmon.8
MANPAGES4 = $(filter %.4,$(MANPAGES))
MANPAGES5 = $(filter %.5,$(MANPAGES))
MANPAGES8 = $(filter %.8,$(MANPAGES))
GENERATED = $(GEN_MANPAGES:%=man/%) $(GEN_SYSTEMD_UNITS:%=systemd/%) $(GEN_UDEV_RULES:%=udev/%) \
		systemd/mdadm.shutdown misc/mdcheck misc/mdadm-testsuite

# The values that sed substitutes are not files, so make has no timestamp
# to compare them against and does not notice "make BINDIR=...". Record
# each value in a stamp file of its own, rewritten only when the value
# changes, and let a generated file depend on the stamps of the tokens
# its template uses.
SUBST_VARS = BINDIR MISCDIR CONFFILE CONFFILE2 MAP_PATH DEFAULT_METADATA \
		TESTSDIR TESTSEXECDIR
SUBST_STAMPS = $(SUBST_VARS:%=.subst-%)

.PHONY: all man check_rundir everything everything-test \
	install install-static install-man install-udev install-systemd install-bin install-testsuite \
	uninstall uninstall-udev test clean dist testdist udev-rules FORCE

all : mdadm mdmon $(GENERATED)
man : mdadm.man md.man mdadm.conf.man mdmon.man raid6check.man

udev-rules: $(GEN_UDEV_RULES:%=udev/%)

FORCE:

.subst-%: FORCE
	@echo '$($*)' | cmp -s - $@ 2>/dev/null || echo '$($*)' > $@

man/mdadm.8 : .subst-DEFAULT_METADATA .subst-MAP_PATH .subst-CONFFILE .subst-CONFFILE2
man/mdadm.conf.5 : .subst-CONFFILE .subst-CONFFILE2
$(GEN_SYSTEMD_UNITS:%=systemd/%) : .subst-BINDIR .subst-MISCDIR
$(GEN_UDEV_RULES:%=udev/%) : .subst-BINDIR
systemd/mdadm.shutdown : .subst-BINDIR
misc/mdcheck : .subst-BINDIR
misc/mdadm-testsuite : .subst-TESTSDIR .subst-TESTSEXECDIR

check_rundir:
	@if [ ! -d "$(dir $(RUN_DIR))" -a  "$(CHECK_RUN_DIR)" = 1 ]; then \
		echo "***** Parent of $(RUN_DIR) does not exist.  Maybe set different RUN_DIR="; \
		echo "*****  e.g. make RUN_DIR=/dev/.mdadm" ; \
		echo "***** or set CHECK_RUN_DIR=0"; exit 1; \
	fi

everything: all swap_super raid6check \
	mdadm.Os mdadm.O2 man
everything-test: all swap_super \
	mdadm.Os mdadm.O2 man

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(COVERITY_FLAGS) -o $@ -c $<

mdadm : $(OBJS) | check_rundir
	$(CC) $(CFLAGS) $(LDFLAGS) -o mdadm $(OBJS) $(LDLIBS)

mdadm.Os : $(SRCS) $(INCL)
	$(CC) -o mdadm.Os $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) -DHAVE_STDINT_H -Os $(SRCS) $(LDLIBS)

mdadm.O2 : $(SRCS) $(INCL) mdmon.O2
	$(CC) -o mdadm.O2 $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) -DHAVE_STDINT_H -O2 $(SRCS) $(LDLIBS)

mdmon.O2 : $(MON_SRCS) $(INCL) mdmon.h
	$(CC) -o mdmon.O2 $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) $(MON_LDFLAGS) -DHAVE_STDINT_H -O2 $(MON_SRCS) $(LDLIBS)

mdmon : $(MON_OBJS) | check_rundir
	$(CC) $(CFLAGS) $(LDFLAGS) $(MON_LDFLAGS) -o mdmon $(MON_OBJS) $(LDLIBS)
msg.o: msg.c msg.h

raid6check : raid6check.o mdadm.h $(CHECK_OBJS)
	$(CC) $(CXFLAGS) $(LDFLAGS) -o raid6check raid6check.o $(CHECK_OBJS) -lrt

man/mdadm.8 : man/mdadm.8.in
	sed -e 's,@DEFAULT_METADATA@,$(DEFAULT_METADATA),g' \
	-e 's,@MAP_PATH@,$(MAP_PATH),g' -e 's,@CONFFILE@,$(CONFFILE),g' \
	-e 's,@CONFFILE2@,$(CONFFILE2),g' $< > $@

man/mdadm.conf.5 : man/mdadm.conf.5.in
	sed -e 's,@CONFFILE@,$(CONFFILE),g' \
	-e 's,@CONFFILE2@,$(CONFFILE2),g' $< > $@

systemd/% : systemd/%.in
	sed -e 's,@BINDIR@,$(BINDIR),g;s,@MISCDIR@,$(MISCDIR),g' $< > $@

systemd/mdadm.shutdown : systemd/mdadm.shutdown.in
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@
	chmod +x $@

udev/%.rules : udev/%.rules.in
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@

misc/mdcheck : misc/mdcheck.in
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@
	chmod +x $@

misc/mdadm-testsuite : misc/mdadm-testsuite.in
	sed -e 's,@TESTSDIR@,$(TESTSDIR),g;s,@TESTSEXECDIR@,$(TESTSEXECDIR),g' $< > $@
	chmod +x $@

mdadm.man : man/mdadm.8
	man -l man/mdadm.8 > mdadm.man

mdmon.man : man/mdmon.8
	man -l man/mdmon.8 > mdmon.man

md.man : man/md.4
	man -l man/md.4 > md.man

mdadm.conf.man : man/mdadm.conf.5
	man -l man/mdadm.conf.5 > mdadm.conf.man

raid6check.man : man/raid6check.8
	man -l man/raid6check.8 > raid6check.man

$(OBJS) : $(INCL) mdmon.h
$(MON_OBJS) : $(INCL) mdmon.h

sha1.o : sha1.c sha1.h md5.h
	$(CC) $(CFLAGS) -DHAVE_STDINT_H -o sha1.o -c sha1.c

install : install-bin install-man install-udev

install-man: $(MANPAGES:%=man/%)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN4DIR) $(MANPAGES4:%=man/%)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN5DIR) $(MANPAGES5:%=man/%)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN8DIR) $(MANPAGES8:%=man/%)

install-udev: $(GEN_UDEV_RULES:%=udev/%)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(UDEVDIR)/rules.d $(UDEV_RULES:%=udev/%)

install-systemd: $(GEN_SYSTEMD_UNITS:%=systemd/%) $(SYSTEMD_TIMERS:%=systemd/%) systemd/mdadm.shutdown misc/mdcheck
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(SYSTEMD_DIR) $(SYSTEMD_UNITS:%=systemd/%)
	$(INSTALL) -D -m 755 -t $(DESTDIR)$(SYSTEMD_DIR)-shutdown systemd/mdadm.shutdown
	$(INSTALL) -D -m 755 -t $(DESTDIR)$(MISCDIR) misc/mdcheck

install-bin: mdadm mdmon
	$(INSTALL) -D $(STRIP) -m 755 mdadm $(DESTDIR)$(BINDIR)/mdadm
	$(INSTALL) -D $(STRIP) -m 755 mdmon $(DESTDIR)$(BINDIR)/mdmon

TESTFILES = $(shell find tests -type f | sort)
TESTFILES_DEST = $(TESTFILES:%=$(DESTDIR)$(TESTSDIR)/%)

$(DESTDIR)$(TESTSDIR)/% : %
	$(INSTALL) -D -m 644 $< $@

install-testsuite: swap_super raid6check misc/mdadm-testsuite $(TESTFILES_DEST)
	$(INSTALL) -d $(DESTDIR)$(TESTSDIR) $(DESTDIR)$(TESTSEXECDIR)
	$(INSTALL) -D -m 755 test $(DESTDIR)$(TESTSDIR)/test
	$(INSTALL) -D -m 755 swap_super $(DESTDIR)$(TESTSEXECDIR)/swap_super
	$(INSTALL) -D -m 755 raid6check $(DESTDIR)$(TESTSEXECDIR)/raid6check
	ln -sfr $(DESTDIR)$(TESTSEXECDIR)/raid6check $(DESTDIR)$(TESTSDIR)/raid6check
	$(INSTALL) -D -m 755 misc/mdadm-testsuite $(DESTDIR)$(BINDIR)/mdadm-testsuite

uninstall: uninstall-udev
	rm -f $(DESTDIR)$(BINDIR)/mdadm $(DESTDIR)$(BINDIR)/mdmon
	rm -f $(MANPAGES4:%=$(DESTDIR)$(MAN4DIR)/%)
	rm -f $(MANPAGES5:%=$(DESTDIR)$(MAN5DIR)/%)
	rm -f $(MANPAGES8:%=$(DESTDIR)$(MAN8DIR)/%)
	rm -f $(SYSTEMD_UNITS:%=$(DESTDIR)$(SYSTEMD_DIR)/%)
	rm -f $(DESTDIR)$(SYSTEMD_DIR)-shutdown/mdadm.shutdown
	rm -f $(DESTDIR)$(MISCDIR)/mdcheck
	rm -f $(DESTDIR)$(BINDIR)/mdadm-testsuite
	rm -rf $(DESTDIR)$(TESTSDIR) $(DESTDIR)$(TESTSEXECDIR)

uninstall-udev:
	rm -f $(UDEV_RULES:%=$(DESTDIR)$(UDEVDIR)/rules.d/%)

test: mdadm mdmon swap_super raid6check
	@echo "Please run './test' as root"

clean :
	rm -f mdadm mdmon $(OBJS) $(MON_OBJS) core *.man \
	*.orig *.porig *.rej *.alt merge_file_* \
	mdadm.Os mdadm.O2 mdmon.O2 swap_super init.cpio.gz \
	raid6check raid6check.o $(GENERATED) $(SUBST_STAMPS)
	rm -rf cov-int

dist : clean
	./makedist

testdist : everything-test clean
	./makedist test

TAGS :
	etags *.h *.c

DISTRO_MAKEFILE := $(wildcard distropkg/Makefile)
ifdef DISTRO_MAKEFILE
include $(DISTRO_MAKEFILE)
endif
