#
# mdadm test suite data
#

include ../make.tmpl

TESTFILES = $(patsubst ./%,%,$(shell find . -type f | sort))
TESTFILES := $(filter-out Makefile clustered/%,$(TESTFILES))
TESTDIR = $(DESTDIR)$(TESTSDIR)/tests
TESTFILES_DEST = $(TESTFILES:%=$(TESTDIR)/%)

.PHONY: all install uninstall clean

all:

install: $(TESTFILES_DEST)
	$(INSTALL) -D -m 755 ../test $(DESTDIR)$(TESTSDIR)/test

$(TESTDIR)/%: %
	$(INSTALL) -D -m 644 $< $@

uninstall:
	rm -rf $(DESTDIR)$(TESTSDIR) $(DESTDIR)$(TESTSEXECDIR)

clean:
