R2?=r2
PKG_CONFIG?=pkg-config
LIBEXT:=$(shell $(R2) -H R2_LIBEXT)
PLUGIN=core_nes.$(LIBEXT)

CPPFLAGS+=$(shell $(PKG_CONFIG) --cflags r_core)
CFLAGS?=-O2 -g
CFLAGS+=-Wall -Wextra -fPIC
LDLIBS+=$(shell $(PKG_CONFIG) --libs r_core)

all: $(PLUGIN)

$(PLUGIN): core_nes.c mapper.inc.c ppu.inc.c apu.inc.c audio.inc.c visual.inc.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared core_nes.c -o $@ $(LDFLAGS) $(LDLIBS)

.PHONY: all

PYTHON?=python3

mrproper clean:
	rm -f $(PLUGIN)

test: $(PLUGIN)
	R2="$(R2)" $(PYTHON) tests/test_rom.py "./$(PLUGIN)" "$(ROM)"

test-visual: $(PLUGIN)
	R2="$(R2)" $(PYTHON) tests/test_visual.py "./$(PLUGIN)" "$(ROM)"

.PHONY: test test-visual
