#
# mdadm helper scripts
#

include ../make.tmpl

GENERATED = mdcheck mdadm-testsuite

.PHONY: all install install-mdcheck install-testsuite \
	uninstall uninstall-mdcheck uninstall-testsuite clean

all: $(GENERATED)

mdcheck: mdcheck.in .subst-BINDIR
	sed -e 's,@BINDIR@,$(BINDIR),g' $< > $@
	chmod +x $@

mdadm-testsuite: mdadm-testsuite.in .subst-TESTSDIR .subst-TESTSEXECDIR
	sed -e 's,@TESTSDIR@,$(TESTSDIR),g;s,@TESTSEXECDIR@,$(TESTSEXECDIR),g' $< > $@
	chmod +x $@

install: install-mdcheck install-testsuite

install-mdcheck: mdcheck
	$(INSTALL) -D -m 755 -t $(DESTDIR)$(MISCDIR) mdcheck

install-testsuite: mdadm-testsuite
	$(INSTALL) -D -m 755 -t $(DESTDIR)$(BINDIR) mdadm-testsuite

uninstall: uninstall-mdcheck uninstall-testsuite

uninstall-mdcheck:
	rm -f $(DESTDIR)$(MISCDIR)/mdcheck

uninstall-testsuite:
	rm -f $(DESTDIR)$(BINDIR)/mdadm-testsuite

clean:
	rm -f $(GENERATED) .subst-BINDIR .subst-TESTSDIR .subst-TESTSEXECDIR
