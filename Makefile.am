## SMCRoute - A simple multicast routing tool             -*-Makefile-*-
ACLOCAL_AMFLAGS         = -I m4
SUBDIRS                 = man src
DISTCLEANFILES		= *~ DEADJOE semantic.cache *.gdb *.elf core core.* *.d
doc_DATA		= README.md COPYING smcroute.conf
EXTRA_DIST		= README.md ChangeLog.md autogen.sh smcroute.conf smcroute.default smcroute.init

if ENABLE_TEST
SUBDIRS                += test
endif

if HAVE_SYSTEMD
systemd_DATA            = smcroute.service smcroute@.service
endif

# Workaround for systemd unit file during distcheck
DISTCHECK_CONFIGURE_FLAGS = --with-systemd=$$dc_install_base/$(systemd)
