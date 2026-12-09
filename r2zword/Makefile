R2?=r2
PKG_CONFIG?=pkg-config
LIBEXT:=$(shell $(R2) -H R2_LIBEXT)
R2PM_PLUGDIR?=$(shell $(R2) -H R2_USER_PLUGINS)
PLUGIN=core_r2zword.$(LIBEXT)

CPPFLAGS+=$(shell $(PKG_CONFIG) --cflags r_core)
CFLAGS?=-O2 -g
CFLAGS+=-Wall -fPIC
LDLIBS+=$(shell $(PKG_CONFIG) --libs r_core)

all: $(PLUGIN)

$(PLUGIN): core_r2zword.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared core_r2zword.c -o $@ $(LDFLAGS) $(LDLIBS)

install user-install: $(PLUGIN)
	mkdir -p "$(DESTDIR)$(R2PM_PLUGDIR)"
	cp $(PLUGIN) "$(DESTDIR)$(R2PM_PLUGDIR)/$(PLUGIN)"

uninstall user-uninstall:
	rm -f "$(DESTDIR)$(R2PM_PLUGDIR)/$(PLUGIN)"

clean:
	rm -f $(PLUGIN)
	rm -rf $(PLUGIN).dSYM

.PHONY: all install user-install uninstall user-uninstall clean
