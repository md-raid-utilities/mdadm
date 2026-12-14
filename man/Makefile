#
# mdadm manual pages
#

include ../make.tmpl

MANDIR  ?= /usr/share/man
MAN4DIR = $(MANDIR)/man4
MAN5DIR = $(MANDIR)/man5
MAN8DIR = $(MANDIR)/man8

GEN_MANPAGES = mdadm.8 mdadm.conf.5
MANPAGES = $(GEN_MANPAGES) md.4 mdmon.8
MANPAGES4 = $(filter %.4,$(MANPAGES))
MANPAGES5 = $(filter %.5,$(MANPAGES))
MANPAGES8 = $(filter %.8,$(MANPAGES))
GENERATED = $(GEN_MANPAGES) mdadm.man mdmon.man md.man mdadm.conf.man \
		raid6check.man

.PHONY: all man install uninstall clean

all: $(GEN_MANPAGES)

mdadm.8: mdadm.8.in .subst-DEFAULT_METADATA .subst-MAP_PATH .subst-CONFFILE .subst-CONFFILE2
	sed -e 's/@DEFAULT_METADATA@/$(DEFAULT_METADATA)/g' \
	-e 's,@MAP_PATH@,$(MAP_PATH),g' -e 's,@CONFFILE@,$(CONFFILE),g' \
	-e 's,@CONFFILE2@,$(CONFFILE2),g' $< > $@

mdadm.conf.5: mdadm.conf.5.in .subst-CONFFILE .subst-CONFFILE2
	sed -e 's,@CONFFILE@,$(CONFFILE),g' \
	-e 's,@CONFFILE2@,$(CONFFILE2),g' $< > $@

man: mdadm.man mdmon.man md.man mdadm.conf.man raid6check.man

mdadm.man: mdadm.8
	man -l $< > $@

mdmon.man: mdmon.8
	man -l $< > $@

md.man: md.4
	man -l $< > $@

mdadm.conf.man: mdadm.conf.5
	man -l $< > $@

raid6check.man: raid6check.8
	man -l $< > $@

install: $(MANPAGES)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN4DIR) $(MANPAGES4)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN5DIR) $(MANPAGES5)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(MAN8DIR) $(MANPAGES8)

uninstall:
	rm -f $(MANPAGES4:%=$(DESTDIR)$(MAN4DIR)/%)
	rm -f $(MANPAGES5:%=$(DESTDIR)$(MAN5DIR)/%)
	rm -f $(MANPAGES8:%=$(DESTDIR)$(MAN8DIR)/%)

clean:
	rm -f $(GENERATED) .subst-DEFAULT_METADATA .subst-MAP_PATH \
		.subst-CONFFILE .subst-CONFFILE2
