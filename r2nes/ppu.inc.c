/* radare2 - LGPL - Copyright 2026 - pancake */

#define NES_WIDTH 256
#define NES_HEIGHT 240
#define NES_FRAME_SIZE (NES_WIDTH * NES_HEIGHT * 3)
#define NES_FRAMEBUFFER 0x10000

typedef struct {
	ut8 ctrl, mask, status, latch, buffer, oam_addr, fine_x;
	ut16 addr, scroll;
	bool second_write;
	ut8 nametables[0x1000];
	ut8 palette[256];
	ut8 oam[256];
	ut8 pixels[NES_FRAME_SIZE];
	int dot, line;
	bool nmi;
	ut64 frames;
} NesPpu;

static const ut32 nes_palette[64] = {
	0x626262, 0x001fb2, 0x2404c8, 0x5200b2, 0x730076, 0x800024, 0x730b00, 0x522800,
	0x244400, 0x005700, 0x005c00, 0x005324, 0x003c76, 0x000000, 0x000000, 0x000000,
	0xababab, 0x0d57ff, 0x4b30ff, 0x8a13ff, 0xbc08d6, 0xd21269, 0xc72e00, 0x9d5400,
	0x607b00, 0x209800, 0x00a300, 0x009942, 0x007db4, 0x000000, 0x000000, 0x000000,
	0xffffff, 0x53aeff, 0x9085ff, 0xd365ff, 0xff57ff, 0xff5dcf, 0xff7757, 0xfa9e00,
	0xbdc700, 0x7ae700, 0x43f611, 0x26ef7e, 0x2cd5f6, 0x4e4e4e, 0x000000, 0x000000,
	0xffffff, 0xb6e1ff, 0xced1ff, 0xe9c3ff, 0xffbcff, 0xffbdf4, 0xffc6c3, 0xffd59a,
	0xe9e681, 0xcef481, 0xb6fb9a, 0xa9fac3, 0xa9f0f4, 0xb8b8b8, 0x000000, 0x000000,
};

static unsigned nes_nametable(const NesMapper *mapper, ut16 addr) {
	unsigned table = (addr >> 10) & 3;
	// MMC3 mirroring: vertical keeps the low bank bit, horizontal keeps the high bit.
	const unsigned mirror = mapper->cpu[6];
	table = (mirror & 2)? mirror & 1: (mirror & 1)? table >> 1: table & 1;
	return (table << 10) | (addr & 0x3ff);
}

static unsigned nes_palette_index(const NesMapper *mapper, ut16 addr) {
	const bool extended = mapper->video[0] & 0x86;
	const unsigned slot = addr & (extended? 0xff: 0x1f);
	return slot < 32 && !(slot & 3)? slot & 15: slot;
}

static ut8 nes_ppu_read(const NesPpu *ppu, const NesMapper *mapper, const ut8 *flash, ut16 addr) {
	addr &= 0x3fff;
	if (addr < 0x2000) {
		return flash[mapper->chr[addr >> 10] + (addr & 0x3ff)];
	}
	if (addr < 0x3f00) {
		return ppu->nametables[nes_nametable (mapper, addr)];
	}
	return ppu->palette[nes_palette_index (mapper, addr)];
}

static void nes_ppu_write(NesPpu *ppu, const NesMapper *mapper, ut16 addr, ut8 value) {
	addr &= 0x3fff;
	if (addr >= 0x3f00) {
		ppu->palette[nes_palette_index (mapper, addr)] = value;
	} else if (addr >= 0x2000) {
		ppu->nametables[nes_nametable (mapper, addr)] = value;
	}
}

static ut8 nes_ppu_register_read(NesPpu *ppu, const NesMapper *mapper, const ut8 *flash, int reg) {
	switch (reg) {
	case 2:
		ppu->latch = (ppu->status & 0xe0) | (ppu->latch & 31);
		ppu->status &= ~0x80;
		ppu->second_write = false;
		break;
	case 4:
		ppu->latch = ppu->oam[ppu->oam_addr];
		break;
	case 7: {
		const ut16 addr = ppu->addr & 0x3fff;
		ppu->latch = addr >= 0x3f00? nes_ppu_read (ppu, mapper, flash, addr): ppu->buffer;
		ppu->buffer = nes_ppu_read (ppu, mapper, flash, addr >= 0x3f00? addr - 0x1000: addr);
		ppu->addr = (ppu->addr + ((ppu->ctrl & 4)? 32: 1)) & 0x7fff;
		break;
	}
	}
	return ppu->latch;
}

static void nes_ppu_register_write(NesPpu *ppu, const NesMapper *mapper, int reg, ut8 value) {
	ppu->latch = value;
	switch (reg) {
	case 0:
		if ((value & 0x80) && !(ppu->ctrl & 0x80) && (ppu->status & 0x80)) {
			ppu->nmi = true;
		}
		ppu->ctrl = value;
		ppu->scroll = (ppu->scroll & ~0x0c00) | ((value & 3) << 10);
		break;
	case 1:
		ppu->mask = value;
		break;
	case 3:
		ppu->oam_addr = value;
		break;
	case 4:
		ppu->oam[ppu->oam_addr++] = value;
		break;
	case 5:
		if (ppu->second_write) {
			ppu->scroll = (ppu->scroll & ~0x73e0) | ((value >> 3) << 5) | ((value & 7) << 12);
		} else {
			ppu->scroll = (ppu->scroll & ~0x001f) | (value >> 3);
			ppu->fine_x = value & 7;
		}
		ppu->second_write = !ppu->second_write;
		break;
	case 6:
		if (ppu->second_write) {
			ppu->scroll = (ppu->scroll & 0x7f00) | value;
			ppu->addr = ppu->scroll;
		} else {
			ppu->scroll = (ppu->scroll & 0xff) | ((value & 0x3f) << 8);
		}
		ppu->second_write = !ppu->second_write;
		break;
	case 7:
		nes_ppu_write (ppu, mapper, ppu->addr, value);
		ppu->addr = (ppu->addr + ((ppu->ctrl & 4)? 32: 1)) & 0x7fff;
		break;
	}
}

static ut32 nes_extended_color(const NesPpu *ppu, int slot) {
	const unsigned color = (ppu->palette[slot + 128] << 8) | ppu->palette[slot];
	const unsigned red = (color >> 10) & 31;
	const unsigned green = (color >> 5) & 31;
	const unsigned blue = color & 31;
	return (red * 255 / 31 << 16) | (green * 255 / 31 << 8) | (blue * 255 / 31);
}

static int nes_palette_slot(int pixel, int attr, bool sprite) {
	return ((pixel & 12) << 3) | ((attr & 3) << 2) | (pixel & 3) | (sprite? 16: 0);
}

static int nes_pattern_pixel(const NesMapper *mapper, const ut8 *flash,
		ut16 addr, int shift, bool sprite) {
	ut32 offset = mapper->chr[addr >> 10] + (addr & 0x3ff);
	const bool extended = mapper->video[0] & (sprite? 4: 2);
	const bool interleaved = mapper->video[0] & 0x40;
	ut32 upper = 0;
	unsigned plane_step = 8;
	if (extended) {
		if (interleaved) {
			offset <<= 1;
			plane_step = 16;
			upper = 1;
		} else {
			offset = ((offset & ~15U) << 1) | (offset & 15);
			upper = 16;
		}
	}
	const ut32 mask = mapper->flash_mask;
	unsigned pixel = (flash[offset & mask] >> shift) & 1;
	pixel |= ((flash[(offset + plane_step) & mask] >> shift) & 1) << 1;
	if (extended) {
		pixel |= ((flash[(offset + upper) & mask] >> shift) & 1) << 2;
		pixel |= ((flash[(offset + upper + plane_step) & mask] >> shift) & 1) << 3;
	}
	return pixel;
}

static void nes_pixel(NesPpu *ppu, const NesMapper *mapper, int x, int y, int slot) {
	const ut8 color = ppu->palette[slot] & ((ppu->mask & 1)? 0x30: 0x3f);
	const ut32 rgb = (mapper->video[0] & 0x80)? nes_extended_color (ppu, slot): nes_palette[color];
	ut8 *out = ppu->pixels + (y * NES_WIDTH + x) * 3;
	out[0] = rgb >> 16;
	out[1] = rgb >> 8;
	out[2] = rgb;
}

static void nes_scanline(NesPpu *ppu, const NesMapper *mapper, const ut8 *flash, int y) {
	ut8 background[NES_WIDTH] = {0};
	int tile_y = (y + (((ppu->scroll >> 5) & 31) << 3) + (ppu->scroll >> 12)) % 480;
	unsigned table_y = ((ppu->scroll >> 11) + tile_y / 240) & 1;
	tile_y %= 240;
	int x;
	for (x = 0; x < NES_WIDTH; x++) {
		int slot = 0;
		if ((ppu->mask & 8) && (x >= 8 || (ppu->mask & 2))) {
			const int tile_x = x + ((ppu->scroll & 31) << 3) + ppu->fine_x;
			const unsigned table_x = ((ppu->scroll >> 10) + tile_x / 256) & 1;
			const int col = (tile_x >> 3) & 31;
			const int row = tile_y >> 3;
			const ut16 base = 0x2000 | ((table_y * 2 + table_x) << 10);
			const ut8 tile = nes_ppu_read (ppu, mapper, flash, base + row * 32 + col);
			const ut16 pattern = ((ppu->ctrl & 0x10)? 0x1000: 0) + tile * 16 + (tile_y & 7);
			const int shift = 7 - (tile_x & 7);
			background[x] = nes_pattern_pixel (mapper, flash, pattern, shift, false);
			if (background[x]) {
				const ut8 attr = nes_ppu_read (ppu, mapper, flash, base + 0x3c0 + (row / 4) * 8 + col / 4);
				const int quadrant = ((row & 2) << 1) | (col & 2);
				slot = nes_palette_slot (background[x], attr >> quadrant, false);
			}
		}
		nes_pixel (ppu, mapper, x, y, slot);
	}
	if (!(ppu->mask & 0x10)) {
		return;
	}
	bool sprite_pixel[NES_WIDTH] = {0};
	const int height = (ppu->ctrl & 0x20)? 16: 8;
	int count = 0;
	int i;
	for (i = 0; i < 256; i += 4) {
		int row = y - (ppu->oam[i] + 1);
		if (row < 0 || row >= height) {
			continue;
		}
		if (++count > 8) {
			ppu->status |= 0x20;
			break;
		}
		const ut8 tile = ppu->oam[i + 1];
		const ut8 attr = ppu->oam[i + 2];
		if (attr & 0x80) {
			row = height - 1 - row;
		}
		const ut16 pattern = height == 16
			? ((tile & 1) * 0x1000) + ((tile & 0xfe) + row / 8) * 16 + (row & 7)
			: ((ppu->ctrl & 8)? 0x1000: 0) + tile * 16 + row;
		int col;
		for (col = 0; col < 8; col++) {
			x = ppu->oam[i + 3] + col;
			if (x >= NES_WIDTH || (x < 8 && !(ppu->mask & 4)) || sprite_pixel[x]) {
				continue;
			}
			const int shift = (attr & 0x40)? col: 7 - col;
			const int pixel = nes_pattern_pixel (mapper, flash, pattern, shift, true);
			if (pixel) {
				sprite_pixel[x] = true;
				if (!i && background[x] && x < 255) {
					ppu->status |= 0x40;
				}
				if (!(attr & 0x20) || !background[x]) {
					nes_pixel (ppu, mapper, x, y, nes_palette_slot (pixel, attr, true));
				}
			}
		}
	}
}
