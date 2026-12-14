#
# mdadm udev rules
#

include ../make.tmpl

UDEVDIR ?= $(shell $(PKG_CONFIG) --variable=udevdir udev 2>/dev/null)
ifeq ($(strip $(UDEVDIR)),)
UDEVDIR = /lib/udev
endif

GEN_UDEV_RULES = 63-md-raid-arrays.rules 64-md-raid-assembly.rules \
		69-md-clustered-confirm-device.rules
UDEV_RULES = 01-md-raid-creating.rules $(GEN_UDEV_RULES)

.PHONY: all install uninstall clean

all: $(GEN_UDEV_RULES)

$(GEN_UDEV_RULES): .subst-BINDIR

%.rules: %.rules.in
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@

install: $(UDEV_RULES)
	$(INSTALL) -D -m 644 -t $(DESTDIR)$(UDEVDIR)/rules.d $(UDEV_RULES)

uninstall:
	rm -f $(UDEV_RULES:%=$(DESTDIR)$(UDEVDIR)/rules.d/%)

clean:
	rm -f $(GEN_UDEV_RULES) .subst-BINDIR
