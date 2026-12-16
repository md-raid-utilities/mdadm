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

include make.tmpl

# Directories that have something to build.
SUBDIRS = udev systemd man misc
# tests has no build step, but clean descends into it as well.
CLEAN_SUBDIRS = $(SUBDIRS) tests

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
# The flags below are appended with "override" because make drops a
# plain "+=" for a command line variable. Without it "make CWFLAGS=..."
# would build something different from the "make install" that reuses
# the value from CONFIG_MK, see make.tmpl.
ifdef WARN_UNUSED
override CWFLAGS += -Wp -O3
endif

ifeq ($(origin FALLTHROUGH), undefined)
	FALLTHROUGH := $(shell $(CC) -Q --help=warnings 2>&1 | grep "implicit-fallthrough" | wc -l)
	ifneq "$(FALLTHROUGH)"  "0"
	override CWFLAGS += -Wimplicit-fallthrough=0
	endif
endif

ifeq ($(origin FORMATOVERFLOW), undefined)
	FORMATOVERFLOW := $(shell $(CC) -Q --help=warnings 2>&1 | grep "format-overflow" | wc -l)
	ifneq "$(FORMATOVERFLOW)"  "0"
	override CWFLAGS += -Wformat-overflow
	endif
endif

ifeq ($(origin STRINGOPOVERFLOW), undefined)
	STRINGOPOVERFLOW := $(shell $(CC) -Q --help=warnings 2>&1 | grep "stringop-overflow" | wc -l)
	ifneq "$(STRINGOPOVERFLOW)"  "0"
	override CWFLAGS += -Wstringop-overflow
	endif
endif

ifeq ($(origin NOSTRICTOVERFLOW), undefined)
	NOSTRICTOVERFLOW := $(shell $(CC) -Q --help=warning 2>&1 | grep "strict-overflow" | wc -l)
	ifneq "$(NOSTRICTOVERFLOW)"  "0"
	override CWFLAGS += -fno-strict-overflow
	endif
endif

ifeq ($(origin NODELETENULLPOINTER), undefined)
	NODELETENULLPOINTER := $(shell $(CC) -Q --help=optimizers 2>&1 | grep "delete-null-pointer-checks" | wc -l)
	ifneq "$(NODELETENULLPOINTER)"  "0"
	override CWFLAGS += -fno-delete-null-pointer-checks
	endif
endif

ifeq ($(origin WRAPV), undefined)
	WRAPV := $(shell $(CC) -Q --help=optimizers 2>&1 | grep "wrapv" | wc -l)
	ifneq "$(WRAPV)"  "0"
	override CWFLAGS += -fwrapv
	endif
endif

ifdef DEBIAN
override CPPFLAGS += -DDEBIAN
endif
ifdef DEFAULT_OLD_METADATA
override CPPFLAGS += -DDEFAULT_OLD_METADATA
endif
override CPPFLAGS += -DBINDIR=\"$(BINDIR)\"

# These settings use "?=" to keep a value restored from CONFIG_MK,
# which a plain "=" would discard. See make.tmpl.
MAILCMD ?= /usr/sbin/sendmail -t
CONFFILEFLAGS = -DCONFFILE=\"$(CONFFILE)\" -DCONFFILE2=\"$(CONFFILE2)\"
# Both MAP_DIR and MDMON_DIR should be somewhere that persists across the
# pivotroot from early boot to late boot.
# /run is best, but for distros that don't support that.
# /dev can work, in which case you probably want /dev/.mdadm
CHECK_RUN_DIR ?= 1
# Reshape backup file links must survive a reboot.
BACKUP_DIR ?= /var/lib/mdadm
MDMON_DIR ?= $(RUN_DIR)
# place for autoreplace cookies
FAILED_SLOTS_DIR ?= $(RUN_DIR)/failed-slots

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

# The values above that end up in the programs as preprocessor
# defines, each one stamped in .subst-NAME by the rule in make.tmpl.
# The list holds make variable names. A value can reach the sources
# under a different name: MAILCMD arrives as the Sendmail define.
# VERSION and VERS_DATE are not settings but follow the git state, so
# their stamps change whenever HEAD moves and ReadMe.o picks up the
# new version string.
#
# The whole set is used by the targets that compile every source in a
# single command and by clean; an object file depends only on the
# stamps of the values it really uses, see "The compiled-in values"
# below.
SUBST_VARS = BINDIR CONFFILE CONFFILE2 MAP_DIR MAP_FILE BACKUP_DIR \
	     MDMON_DIR FAILED_SLOTS_DIR MAILCMD DEBIAN DEFAULT_OLD_METADATA \
	     EXTRAVERSION VERSION VERS_DATE
SUBST_STAMPS = $(SUBST_VARS:%=.subst-%)

# The glibc TLS ABI requires applications that call clone(2) to set up
# TLS data structures, use pthreads until mdmon implements this support
USE_PTHREADS ?= 1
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

ALL_TARGETS = $(addprefix all-,$(SUBDIRS))
CLEAN_TARGETS = $(addprefix clean-,$(CLEAN_SUBDIRS))

.PHONY: all man check_rundir everything \
	install install-man install-udev install-systemd install-bin install-testsuite \
	uninstall uninstall-man uninstall-udev uninstall-systemd uninstall-bin \
	uninstall-testsuite test clean distclean udev-rules \
	$(ALL_TARGETS) $(CLEAN_TARGETS)

all : mdadm mdmon $(ALL_TARGETS)

# Ordered after all-man so that a parallel "make everything" does not run
# two sub-makes in man/ at the same time.
man: all-man
	$(MAKE) -C man/ man

$(ALL_TARGETS):
	$(MAKE) -C $(@:all-%=%) all

udev-rules:
	$(MAKE) -C udev all

check_rundir:
	@if [ ! -d "$(dir $(RUN_DIR))" -a  "$(CHECK_RUN_DIR)" = 1 ]; then \
		echo "***** Parent of $(RUN_DIR) does not exist.  Maybe set different RUN_DIR="; \
		echo "*****  e.g. make RUN_DIR=/dev/.mdadm" ; \
		echo "***** or set CHECK_RUN_DIR=0"; exit 1; \
	fi

everything: all swap_super raid6check \
	mdadm.Os mdadm.O2 man

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(COVERITY_FLAGS) -o $@ -c $<

mdadm : $(OBJS) | check_rundir
	$(CC) $(CFLAGS) $(LDFLAGS) -o mdadm $(OBJS) $(LDLIBS)

mdadm.Os : $(SRCS) $(INCL) $(SUBST_STAMPS)
	$(CC) -o mdadm.Os $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) -DHAVE_STDINT_H -Os $(SRCS) $(LDLIBS)

mdadm.O2 : $(SRCS) $(INCL) mdmon.O2 $(SUBST_STAMPS)
	$(CC) -o mdadm.O2 $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) -DHAVE_STDINT_H -O2 $(SRCS) $(LDLIBS)

mdmon.O2 : $(MON_SRCS) $(INCL) mdmon.h $(SUBST_STAMPS)
	$(CC) -o mdmon.O2 $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) $(MON_LDFLAGS) -DHAVE_STDINT_H -O2 $(MON_SRCS) $(LDLIBS)

mdmon : $(MON_OBJS) | check_rundir
	$(CC) $(CFLAGS) $(LDFLAGS) $(MON_LDFLAGS) -o mdmon $(MON_OBJS) $(LDLIBS)
msg.o: msg.c msg.h

raid6check : raid6check.o mdadm.h $(CHECK_OBJS)
	$(CC) $(CXFLAGS) $(LDFLAGS) -o raid6check raid6check.o $(CHECK_OBJS) -lrt

$(OBJS) : $(INCL) mdmon.h
$(MON_OBJS) : $(INCL) mdmon.h

# The compiled-in values. Each object depends on the stamps of the
# values it uses, so that "make BINDIR=..." recompiles those objects
# and leaves the rest alone. A value a source only tests for, such as
# DEBIAN, counts as a use like any other. The headers only carry the
# #ifndef fallbacks and do not count as a use. Keep the list in sync
# when a source starts or stops using one of the values.
policy.o util.o : .subst-BINDIR
config.o : .subst-CONFFILE .subst-CONFFILE2
mapfile.o : .subst-MAP_DIR .subst-MAP_FILE
Grow.o : .subst-BACKUP_DIR
mdmon.o mdmonitor.o msg.o util.o : .subst-MDMON_DIR
policy.o : .subst-FAILED_SLOTS_DIR
mdmonitor.o : .subst-MAILCMD		# MAILCMD is -DSendmail in the sources
config.o : .subst-DEBIAN
super0.o super1.o : .subst-DEFAULT_OLD_METADATA
ReadMe.o : .subst-EXTRAVERSION .subst-VERSION .subst-VERS_DATE

sha1.o : sha1.c sha1.h md5.h
	$(CC) $(CFLAGS) -DHAVE_STDINT_H -o sha1.o -c sha1.c

install : install-bin install-man install-udev

# Wait for the directory build first so that the build and the install
# from a directory do not run at the same time when a parallel
# "make all install-..." asks for both.
install-man: all-man
	$(MAKE) -C man install

install-udev: all-udev
	$(MAKE) -C udev install

install-systemd: all-systemd all-misc
	$(MAKE) -C systemd install
	$(MAKE) -C misc install-mdcheck

install-bin: mdadm mdmon
	$(INSTALL) -D $(STRIP) -m 755 mdadm $(DESTDIR)$(BINDIR)/mdadm
	$(INSTALL) -D $(STRIP) -m 755 mdmon $(DESTDIR)$(BINDIR)/mdmon

install-testsuite: all-misc swap_super raid6check
	$(INSTALL) -d $(DESTDIR)$(TESTSDIR) $(DESTDIR)$(TESTSEXECDIR)
	$(MAKE) -C tests install
	$(INSTALL) -D -m 755 swap_super $(DESTDIR)$(TESTSEXECDIR)/swap_super
	$(INSTALL) -D -m 755 raid6check $(DESTDIR)$(TESTSEXECDIR)/raid6check
	ln -sfr $(DESTDIR)$(TESTSEXECDIR)/raid6check $(DESTDIR)$(TESTSDIR)/raid6check
	$(MAKE) -C misc install-testsuite

# One uninstall target per install target, each removing what its
# counterpart above installs.
uninstall: uninstall-bin uninstall-man uninstall-udev uninstall-systemd \
	uninstall-testsuite

uninstall-man:
	$(MAKE) -C man uninstall

uninstall-udev:
	$(MAKE) -C udev uninstall

uninstall-systemd:
	$(MAKE) -C systemd uninstall
	$(MAKE) -C misc uninstall-mdcheck

uninstall-bin:
	rm -f $(DESTDIR)$(BINDIR)/mdadm $(DESTDIR)$(BINDIR)/mdmon

uninstall-testsuite:
	$(MAKE) -C misc uninstall-testsuite
	$(MAKE) -C tests uninstall

test: mdadm mdmon swap_super raid6check
	@echo "Please run './test' as root"

clean : $(CLEAN_TARGETS)
	rm -f mdadm mdmon $(OBJS) $(MON_OBJS) core \
	*.orig *.porig *.rej *.alt merge_file_* \
	mdadm.Os mdadm.O2 mdmon.O2 swap_super \
	raid6check raid6check.o $(SUBST_STAMPS)
	rm -rf cov-int

$(CLEAN_TARGETS):
	$(MAKE) -C $(@:clean-%=%) clean

# clean keeps the settings recorded in CONFIG_MK so that the next
# build still uses them, distclean drops them as well.
distclean : clean
	rm -f $(CONFIG_MK)

TAGS :
	etags *.h *.c

DISTRO_MAKEFILE := $(wildcard distropkg/Makefile)
ifdef DISTRO_MAKEFILE
include $(DISTRO_MAKEFILE)
endif
