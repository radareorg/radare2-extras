/* radare2 - LGPL - Copyright 2026 - pancake */

typedef struct {
	ut8 cpu[12], video[16];
	ut8 select;
	ut32 prg[4], chr[8], flash_mask;
	int irq_counter;
	bool irq_running, irq_enable, irq, scrambled;
} NesMapper;

static void nes_mapper_banks(NesMapper *mapper, ut32 mask) {
	mapper->flash_mask = mask;
	const bool swap = mapper->cpu[5] & 0x40;
	const ut8 other = (mapper->cpu[11] & 0x40)? mapper->cpu[9]: 0xfe;
	const ut8 slots[] = { swap? other: mapper->cpu[7], mapper->cpu[8],
		swap? mapper->cpu[7]: other, 0xff };
	const int size = mapper->cpu[11] & 7;
	const unsigned inner = size == 7? 0xff: 0x3f >> size;
	const ut32 outer = (mapper->cpu[0] & 0xf0) << 17;
	int i;
	for (i = 0; i < 4; i++) {
		const ut32 bank = (mapper->cpu[10] & ~inner & 0xff) | (slots[i] & inner);
		mapper->prg[i] = (outer | (bank << 13)) & mask;
	}

	const unsigned masks[] = { 0xff, 0x7f, 0x3f, 0xff, 0x1f, 0x0f, 7, 0xff };
	const unsigned video_inner = masks[mapper->video[10] & 7];
	const ut32 video_outer = ((mapper->cpu[0] & 15) << 21) | ((mapper->video[8] & 0x70) << 14);
	for (i = 0; i < 8; i++) {
		int slot = i ^ ((mapper->cpu[5] & 0x80)? 4: 0);
		unsigned bank = slot < 4
			? (mapper->video[6 + slot / 2] & 0xfe) | (slot & 1)
			: mapper->video[slot - 2];
		bank = (bank & video_inner) | (mapper->video[10] & ~video_inner);
		mapper->chr[i] = (video_outer | (bank << 10)) & mask;
	}
}

static void nes_mapper_cpu_write(NesMapper *mapper, unsigned reg, ut8 value) {
	mapper->cpu[reg] = value;
	switch (reg) {
	case 1:
		mapper->irq_running = false;
		break;
	case 2:
		mapper->irq_counter = mapper->cpu[1];
		mapper->irq_running = true;
		break;
	case 3:
		mapper->irq = false;
		mapper->irq_enable = false;
		break;
	case 4:
		mapper->irq_enable = true;
		break;
	}
}

static void nes_mapper_mmc3_write(NesMapper *mapper, ut16 addr, ut8 value) {
	switch (addr & 0xe001) {
	case 0x8000:
		mapper->select = value & 7;
		mapper->cpu[5] = value & 0xc0;
		break;
	case 0x8001: {
		static const ut8 video_reg[] = { 6, 7, 2, 3, 4, 5 };
		if (mapper->select < 6) {
			mapper->video[video_reg[mapper->select]] = value;
		} else {
			mapper->cpu[mapper->select + 1] = value;
		}
		break;
	}
	case 0xa000:
		nes_mapper_cpu_write (mapper, 6, value);
		break;
	case 0xc000:
		nes_mapper_cpu_write (mapper, 1, value);
		break;
	case 0xc001:
		nes_mapper_cpu_write (mapper, 2, value);
		break;
	case 0xe000:
		nes_mapper_cpu_write (mapper, 3, value);
		break;
	case 0xe001:
		nes_mapper_cpu_write (mapper, 4, value);
		break;
	}
}

static ut8 nes_opcode(const NesMapper *mapper, ut8 raw) {
	if (mapper->scrambled && ((raw ^ (raw << 1)) & 0x40)) {
		return raw ^ 0x60;
	}
	return raw;
}
