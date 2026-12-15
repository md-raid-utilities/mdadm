#
# mdadm systemd units
#

include ../make.tmpl

SYSTEMD_DIR ?= /lib/systemd/system

GEN_SYSTEMD_UNITS = mdmon@.service mdmonitor.service mdadm-last-resort@.service \
		mdadm-grow-continue@.service mdcheck_start.service \
		mdcheck_continue.service mdmonitor-oneshot.service
SYSTEMD_TIMERS = mdadm-last-resort@.timer mdcheck_start.timer \
		mdcheck_continue.timer mdmonitor-oneshot.timer
SYSTEMD_UNITS = $(GEN_SYSTEMD_UNITS) $(SYSTEMD_TIMERS)
GENERATED = $(GEN_SYSTEMD_UNITS) mdadm.shutdown

.PHONY: all install uninstall clean

all: $(GENERATED)

$(GEN_SYSTEMD_UNITS): .subst-BINDIR .subst-MISCDIR

%.service: %.service.in
	sed -e 's,@BINDIR@,$(BINDIR),g;s,@MISCDIR@,$(MISCDIR),g' $< > $@

mdadm.shutdown: mdadm.shutdown.in .subst-BINDIR
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@
	chmod +x $@

install: all
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(SYSTEMD_DIR) $(SYSTEMD_UNITS)
	$(INSTALL) -D -m 755 -t $(DESTDIR)$(SYSTEMD_DIR)-shutdown mdadm.shutdown

uninstall:
	rm -f $(SYSTEMD_UNITS:%=$(DESTDIR)$(SYSTEMD_DIR)/%)
	rm -f $(DESTDIR)$(SYSTEMD_DIR)-shutdown/mdadm.shutdown

clean:
	rm -f $(GENERATED) .subst-BINDIR .subst-MISCDIR
