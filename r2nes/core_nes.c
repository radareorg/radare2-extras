/* radare2 - LGPL - Copyright 2026 - pancake */

#include <r_core.h>
#include "mapper.inc.c"
#include "ppu.inc.c"

#define NES_CACHE_SIZE 1024
#define NES_NTSC_CPU_HZ 1789773
#define NES_AUDIO_BUFFER 0x40000
#define NES_AUDIO_SIZE 32768
#define NES_RESET 0xfffc
#define NES_NMI 0xfffa
#define NES_IRQ 0xfffe

#include "apu.inc.c"

typedef struct {
	ut64 key;
	char *esil;
	ut8 size, cycles, failcycles, direction;
} NesInstruction;

typedef struct {
	RCore *core;
	int flash_fd, ram_fd, frame_fd, audio_fd;
	ut32 bank, previous_bank, slots[4];
	bool previous_va;
	REsilCallbacks callbacks;
	ut8 *flash;
	ut32 flash_mask;
	NesMapper mapper;
	NesPpu ppu;
	NesApu apu;
	ut8 audio_samples[1024];
	unsigned audio_pending;
	ut64 audio_bytes, audio_cycles;
	NesInstruction cache[NES_CACHE_SIZE];
	ut64 cycles, polls;
	unsigned dma_cycles;
	ut8 held, shift[2], pad1_last;
	bool strobe, stopped;
	ut8 io_regs[0x2000];
} Nes;

#include "audio.inc.c"

static Nes *nes_get(REsil *esil) {
	return esil->cb.user;
}

static void nes_update_banks(Nes *nes) {
	nes_mapper_banks (&nes->mapper, nes->flash_mask);
	int i;
	for (i = 0; i < 4; i++) {
		RIOMap *map = r_io_map_get (nes->core->io, nes->slots[i]);
		if (map) {
			map->delta = nes->mapper.prg[i];
		}
	}
}

static ut8 nes_read(Nes *nes, ut16 addr) {
	ut8 byte = 0;
	if (addr < 0x2000) {
		r_io_fd_read_at (nes->core->io, nes->ram_fd, addr & 0xfff, &byte, 1);
		return byte;
	}
	if (addr < 0x4000) {
		if (addr >= 0x2010 && addr <= 0x201f) {
			return nes->mapper.video[addr & 15];
		}
		return nes_ppu_register_read (&nes->ppu, &nes->mapper, nes->flash, addr & 7);
	}
	if (addr < 0x6000) {
		if (addr == 0x4016 || addr == 0x4017) {
			const int port = addr & 1;
			if (nes->strobe) {
				return 0x40 | (port? 0: nes->held & 1);
			}
			byte = nes->shift[port] & 1;
			nes->shift[port] = (nes->shift[port] >> 1) | 0x80;
			return 0x40 | byte;
		}
		if (addr == 0x4015) {
			nes_audio_sync (nes);
			return nes_apu_status (&nes->apu);
		}
		if (addr >= 0x4100 && addr <= 0x410b) {
			return nes->mapper.cpu[addr & 15];
		}
		return nes->io_regs[addr - 0x4000];
	}
	if (addr < 0x8000) {
		r_io_fd_read_at (nes->core->io, nes->ram_fd, addr - 0x6000 + 0x1000, &byte, 1);
		return byte;
	}
	return nes->flash[nes->mapper.prg[(addr - 0x8000) >> 13] + (addr & 0x1fff)];
}

static void nes_write(Nes *nes, ut16 addr, ut8 value) {
	if (addr < 0x2000) {
		r_io_fd_write_at (nes->core->io, nes->ram_fd, addr & 0xfff, &value, 1);
		return;
	}
	if (addr < 0x4000) {
		if (addr >= 0x2010 && addr <= 0x201f) {
			nes->mapper.video[addr & 15] = value;
			nes_update_banks (nes);
		} else {
			nes_ppu_register_write (&nes->ppu, &nes->mapper, addr & 7, value);
		}
		return;
	}
	if (addr < 0x6000) {
		nes->io_regs[addr - 0x4000] = value;
		if (addr <= 0x400f || addr == 0x4015 || addr == 0x4017) {
			nes_audio_sync (nes);
			nes_apu_write (&nes->apu, addr, value);
			return;
		}
		switch (addr) {
		case 0x4014: {
			static const unsigned lengths[] = { 256, 256, 256, 256, 16, 32, 64, 128 };
			const ut8 config = nes->io_regs[0x34];
			const unsigned length = lengths[(config >> 1) & 7];
			const unsigned start = config & 0xf0;
			const unsigned count = length - (start & (length - 1));
			const int port = (config & 1)? 7: 4;
			unsigned i;
			for (i = 0; i < count; i++) {
				const ut16 source = (value << 8) | (start + i);
				nes_ppu_register_write (&nes->ppu, &nes->mapper, port, nes_read (nes, source));
			}
			nes->dma_cycles += count * 2 + 1 + (nes->cycles & 1);
			break;
		}
		case 0x4016:
			if (nes->strobe && !(value & 1)) {
				nes->shift[0] = nes->held;
				nes->shift[1] = 0;
				nes->pad1_last = nes->held;
				nes->polls++;
			}
			nes->strobe = value & 1;
			break;
		case 0x4169:
			nes->mapper.scrambled = !(value & 1);
			break;
		default:
			if (addr >= 0x4100 && addr <= 0x410b) {
				nes_mapper_cpu_write (&nes->mapper, addr & 15, value);
				nes_update_banks (nes);
			}
			break;
		}
		return;
	}
	if (addr < 0x8000) {
		r_io_fd_write_at (nes->core->io, nes->ram_fd, addr - 0x6000 + 0x1000, &value, 1);
		return;
	}
	if (!(nes->mapper.cpu[11] & 8)) {
		nes_mapper_mmc3_write (&nes->mapper, addr, value);
		nes_update_banks (nes);
	}
}

static bool nes_mem_read(REsil *esil, ut64 addr, ut8 *buf, int len) {
	Nes *nes = nes_get (esil);
	int i;
	for (i = 0; i < len; i++) {
		buf[i] = nes_read (nes, addr + i);
	}
	return true;
}

static bool nes_mem_write(REsil *esil, ut64 addr, const ut8 *buf, int len) {
	Nes *nes = nes_get (esil);
	int i;
	for (i = 0; i < len; i++) {
		nes_write (nes, addr + i, buf[i]);
	}
	return true;
}

static void nes_tick(Nes *nes, unsigned cycles) {
	NesPpu *ppu = &nes->ppu;
	nes->cycles += cycles;
	// Catch up at frame-counter events so IRQs are visible to the next instruction.
	if (nes->cycles - nes->audio_cycles >= nes->apu.frame_timer) {
		nes_audio_sync (nes);
	}
	ppu->dot += cycles * 3;
	while (ppu->dot >= 341) {
		ppu->dot -= 341;
		if (ppu->line < NES_HEIGHT) {
			nes_scanline (ppu, &nes->mapper, nes->flash, ppu->line);
			if (nes->mapper.irq_running && ppu->line < 224 && nes->mapper.irq_counter >= 0) {
				if (--nes->mapper.irq_counter < 0 && nes->mapper.irq_enable && (ppu->mask & 0x18)) {
					nes->mapper.irq = true;
				}
			}
		}
		if (++ppu->line == 241) {
			ppu->status |= 0x80;
			ppu->nmi = ppu->ctrl & 0x80;
			r_io_fd_write_at (nes->core->io, nes->frame_fd, 0, ppu->pixels, NES_FRAME_SIZE);
			ppu->frames++;
		} else if (ppu->line == 261) {
			ppu->status &= ~0xe0;
		} else if (ppu->line == 262) {
			ppu->line = 0;
		}
	}
}

static NesInstruction *nes_decode(Nes *nes, ut16 pc, const ut8 bytes[3]) {
	NesInstruction *insn = &nes->cache[pc % NES_CACHE_SIZE];
	const ut64 key = ((ut64)1 << 40) | ((ut64)bytes[2] << 32) | ((ut64)bytes[1] << 24) | ((ut64)bytes[0] << 16) | pc;
	if (insn->key == key) {
		return insn;
	}
	RAnalOp op;
	r_anal_op_init (&op);
	r_anal_op_set_bytes (&op, pc, bytes, 3);
	bool ok = r_arch_session_decode (nes->core->anal->arch->session, &op, R_ARCH_OP_MASK_ESIL);
	ok = ok && op.type != R_ANAL_OP_TYPE_ILL && op.size > 0;
	if (ok) {
		free (insn->esil);
		insn->esil = r_strbuf_drain_nofree (&op.esil);
		insn->cycles = op.cycles;
		insn->failcycles = op.failcycles;
		insn->direction = op.direction;
		insn->size = op.size;
		insn->key = key;
		ok = insn->esil != NULL;
		if (!ok) {
			insn->key = 0;
		}
	}
	r_anal_op_fini (&op);
	return ok? insn: NULL;
}

static unsigned nes_instruction_cycles(Nes *nes, const NesInstruction *insn, const ut8 bytes[3]) {
	RReg *reg = nes->core->anal->reg;
	const unsigned opcode = bytes[0];
	if (insn->failcycles) {
		static const char *const flags[] = { "N", "V", "C", "Z" };
		const bool value = r_reg_getv (reg, flags[opcode >> 6]) != 0;
		return value == !!(opcode & 0x20)? insn->cycles: insn->failcycles;
	}
	if (insn->direction == R_ANAL_OP_DIR_READ) {
		const unsigned mode = opcode & 0x1f;
		ut16 base;
		const char *index;
		if (insn->size == 2 && (mode == 0x11 || mode == 0x13)) {
			base = nes_read (nes, bytes[1]) | (nes_read (nes, (ut8)(bytes[1] + 1)) << 8);
			index = "y";
		} else if (insn->size == 3 && mode >= 0x19) {
			base = r_read_le16 (bytes + 1);
			index = (mode == 0x19 || mode == 0x1b || opcode == 0xbe || opcode == 0xbf)? "y": "x";
		} else {
			return insn->cycles;
		}
		const ut8 offset = r_reg_getv (reg, index);
		return insn->cycles + ((base & 0xff) + offset > 0xff);
	}
	return insn->cycles;
}

static bool nes_step(Nes *nes, RRegItem *pc_reg) {
	REsil *esil = &nes->core->esil.esil;
	RReg *reg = nes->core->anal->reg;
	if (nes->stopped) {
		return false;
	}
	if (nes->ppu.nmi || ((nes->mapper.irq || nes->apu.frame_irq) && !r_reg_getv (reg, "I"))) {
		const unsigned vector = nes->ppu.nmi? NES_NMI: NES_IRQ;
		nes->ppu.nmi = false;
		if (r_esil_fire_interrupt (esil, vector)) {
			nes_tick (nes, 7);
			return true;
		}
		return false;
	}
	const ut16 pc = r_reg_get_value (reg, pc_reg);
	const ut8 raw = nes_read (nes, pc);
	const ut8 bytes[] = { nes_opcode (&nes->mapper, raw),
		nes_read (nes, pc + 1), nes_read (nes, pc + 2) };
	const NesInstruction *insn = nes_decode (nes, pc, bytes);
	if (!insn) {
		R_LOG_ERROR ("Unsupported NES opcode %02x (raw %02x) at %04x", bytes[0], raw, pc);
		nes->stopped = true;
		return false;
	}
	const unsigned cycles = nes_instruction_cycles (nes, insn, bytes);
	r_reg_set_value (reg, pc_reg, (ut16)(pc + insn->size));
	esil->addr = pc;
	r_esil_set_trap (esil, R_ANAL_TRAP_NONE, 0);
	const bool ok = R_STR_ISEMPTY (insn->esil) || r_esil_parse (esil, insn->esil);
	r_esil_stack_free (esil);
	if (!ok || esil->trap) {
		R_LOG_ERROR ("NES ESIL stopped at %04x (opcode %02x, trap %d)", pc, bytes[0], esil->trap);
		nes->stopped = true;
		return false;
	}
	nes_tick (nes, cycles + nes->dma_cycles);
	nes->dma_cycles = 0;
	return true;
}

static void nes_fini(REsil *esil, void *user) {
	Nes *nes = user;
	if (!nes) {
		return;
	}
	RCore *core = nes->core;
	esil->cb = nes->callbacks;
	if (nes->bank != UT32_MAX) {
		r_io_bank_use (core->io, nes->previous_bank);
		int i;
		for (i = 0; i < 4; i++) {
			if (nes->slots[i]) {
				r_io_map_del (core->io, nes->slots[i]);
			}
		}
		r_io_bank_del (core->io, nes->bank);
		r_config_set_b (core->config, "io.va", nes->previous_va);
	}
	if (nes->ram_fd >= 0) {
		r_io_fd_close (core->io, nes->ram_fd);
	}
	if (nes->frame_fd >= 0) {
		r_io_fd_close (core->io, nes->frame_fd);
	}
	if (nes->audio_fd >= 0) {
		r_io_fd_close (core->io, nes->audio_fd);
	}
	if (nes->flash_fd >= 0) {
		r_io_use_fd (core->io, nes->flash_fd);
	}
	r_flag_unset_name (core->flags, "nes.framebuffer");
	r_flag_unset_name (core->flags, "nes.audio");
	int i;
	for (i = 0; i < NES_CACHE_SIZE; i++) {
		free (nes->cache[i].esil);
	}
	free (nes->flash);
	free (nes);
}

static void *nes_alloc(REsil *esil) {
	Nes *nes = R_NEW0 (Nes);
	if (!nes) {
		return NULL;
	}
	nes->core = esil->anal->coreb.core;
	nes->callbacks = esil->cb;
	nes->bank = UT32_MAX;
	nes->flash_fd = nes->ram_fd = nes->frame_fd = nes->audio_fd = -1;
	esil->cb.user = nes;
	esil->cb.hook_mem_read = nes_mem_read;
	esil->cb.hook_mem_write = nes_mem_write;
	return nes;
}

static REsilPlugin nes_plugin = {
	.meta = { .name = "nes", .desc = "NES and VT OneBus peripherals", .license = "LGPL-3.0-only" },
	.init = nes_alloc,
	.fini = nes_fini,
};

static Nes *nes_active(RCore *core) {
	REsil *esil = &core->esil.esil;
	return esil->cb.hook_mem_read == nes_mem_read? nes_get (esil): NULL;
}

static RIOMap *nes_map(RCore *core, int fd, int perm, ut64 offset, ut64 addr, ut64 size, const char *name) {
	RIOMap *map = r_io_map_add (core->io, fd, perm, offset, addr, size);
	if (map) {
		r_io_map_set_name (map, name);
	}
	return map;
}

static Nes *nes_init(RCore *core) {
	REsil *esil = &core->esil.esil;
	Nes *active = nes_active (core);
	const int fd = active? active->flash_fd: r_io_fd_get_current (core->io);
	const ut64 size = r_io_fd_size (core->io, fd);
	if (size < 0x80000 || size > 0x2000000 || (size & (size - 1))) {
		R_LOG_ERROR ("Expected a raw VT OneBus flash dump with power-of-two size");
		return NULL;
	}
	if (active) {
		r_esil_plugin_deactivate (esil, "nes");
	}
	if (!r_config_set (core->config, "asm.arch", "6502")
			|| !r_config_set (core->config, "asm.cpu", "2a03")) {
		return NULL;
	}
	if (!r_esil_get_interrupt (esil, NES_RESET)) {
		R_LOG_ERROR ("The 6502 ESIL reset interrupt is unavailable");
		return NULL;
	}
	if (esil->cb.hook_mem_read || esil->cb.hook_mem_write) {
		R_LOG_ERROR ("Another ESIL peripheral plugin is active");
		return NULL;
	}
	r_libstore_add (esil->libstore, &nes_plugin);
	if (!r_esil_plugin_activate (esil, "nes")) {
		return NULL;
	}
	Nes *nes = nes_active (core);
	if (!nes) {
		r_esil_plugin_deactivate (esil, "nes");
		return NULL;
	}
	nes->flash_fd = fd;
	nes->flash = malloc (size);
	if (!nes->flash || r_io_fd_read_at (core->io, fd, 0, nes->flash, (int)size) != (int)size) {
		goto fail;
	}
	nes->flash_mask = size - 1;
	nes->previous_bank = core->io->bank;
	nes->previous_va = core->io->va;
	RIOBank *bank = r_io_bank_new ("nes");
	if (!bank || !r_io_bank_add (core->io, bank)) {
		r_io_bank_free (bank);
		goto fail;
	}
	nes->bank = bank->id;
	r_io_bank_use (core->io, nes->bank);
	r_config_set_b (core->config, "io.va", true);
	RIODesc *ram = r_io_open_nomap (core->io, "malloc://0x3000", R_PERM_RWX, 0);
	if (!ram) {
		goto fail;
	}
	nes->ram_fd = ram->fd;
	RIODesc *frame = r_io_open_nomap (core->io, "malloc://184320", R_PERM_RW, 0);
	if (!frame) {
		goto fail;
	}
	nes->frame_fd = frame->fd;
	RIODesc *audio = r_io_open_nomap (core->io, "malloc://" STRINGIFY (NES_AUDIO_SIZE), R_PERM_RW, 0);
	if (!audio) {
		goto fail;
	}
	nes->audio_fd = audio->fd;
	int i;
	for (i = 0; i < 4; i++) {
		RIOMap *slot = nes_map (core, fd, R_PERM_RX, 0, 0x8000 + i * 0x2000, 0x2000, "nes.prg");
		if (!slot) {
			goto fail;
		}
		nes->slots[i] = slot->id;
		if (!nes_map (core, ram->fd, R_PERM_RWX, (i & 1) * 0x800, i * 0x800, 0x800, "nes.ram")) {
			goto fail;
		}
	}
	if (!nes_map (core, ram->fd, R_PERM_RWX, 0x1000, 0x6000, 0x2000, "nes.wram")
			|| !nes_map (core, frame->fd, R_PERM_R, 0, NES_FRAMEBUFFER, NES_FRAME_SIZE, "nes.framebuffer")
			|| !nes_map (core, audio->fd, R_PERM_R, 0, NES_AUDIO_BUFFER, NES_AUDIO_SIZE, "nes.audio")) {
		goto fail;
	}
	nes_apu_init (&nes->apu);
	nes->mapper.cpu[8] = 1;
	nes->mapper.cpu[9] = 2;
	nes->mapper.scrambled = true;
	memset (nes->ppu.oam, 0xff, sizeof (nes->ppu.oam));
	nes_update_banks (nes);
	const ut16 reset = r_read_le16 (nes->flash + nes->mapper.prg[3] + 0x1ffc);
	if (reset < 0x8000 || reset == UT16_MAX) {
		R_LOG_ERROR ("Invalid OneBus reset vector %04x", reset);
		goto fail;
	}
	r_reg_arena_zero (core->anal->reg);
	if (!r_esil_fire_interrupt (esil, NES_RESET)) {
		goto fail;
	}
	r_flag_set (core->flags, "nes.framebuffer", NES_FRAMEBUFFER, NES_FRAME_SIZE);
	r_flag_set (core->flags, "nes.audio", NES_AUDIO_BUFFER, NES_AUDIO_SIZE);
	r_io_use_fd (core->io, fd);
	return nes;
fail:
	r_esil_plugin_deactivate (esil, "nes");
	return NULL;
}

static bool nes_run(Nes *nes, ut64 frames) {
	RCons *cons = nes->core->cons;
	RRegItem *pc = r_reg_get (nes->core->anal->reg, "pc", R_REG_TYPE_ALL);
	if (!pc) {
		R_LOG_ERROR ("Missing NES program counter register");
		return false;
	}
	const ut64 end = nes->ppu.frames + frames;
	while (nes->ppu.frames < end && !r_cons_is_breaked (cons)) {
		if (!nes_step (nes, pc)) {
			return false;
		}
	}
	return nes->ppu.frames == end;
}

#include "visual.inc.c"

static RCmdResult nes_call(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *input = r_str_trim_head_ro (ctx->subcmd.a);
	Nes *nes = nes_active (core);
	if (*input == '?') {
		r_cons_println (ctx->cons,
			"| r2nes          reset the VT OneBus firmware emulator\n"
			"| r2nes-         close the emulator and restore the source I/O bank\n"
			"| r2nes run N    execute N frames\n"
			"| r2nes step N   execute N CPU steps\n"
			"| r2nes play    render the screen and play with hjkl, a/s, d and f\n"
			"| r2nes keys N   A=1 B=2 Select=4 Start=8 Up=16 Down=32 Left=64 Right=128\n"
			"| r2nes screen   print the current RGB framebuffer\n"
			"| r2nes status   show current CPU and mapper state");
	} else if (!*input) {
		nes_init (core);
	} else if (!strcmp (input, "-")) {
		if (nes) {
			r_esil_plugin_deactivate (&core->esil.esil, "nes");
		}
	} else if (!strcmp (input, "play") || r_str_startswith (input, "play ")) {
		const ut64 hold_ms = input[4]? r_num_math (core->num, input + 5): 180;
		if (!hold_ms || hold_ms > 5000) {
			R_LOG_ERROR ("Key hold must be between 1 and 5000 ms");
		} else {
			nes = nes? nes: nes_init (core);
			if (nes) {
				nes_play (nes, hold_ms);
			}
		}
	} else if (!nes) {
		R_LOG_ERROR ("Initialize the firmware with r2nes first");
	} else if (r_str_startswith (input, "run ")) {
		const ut64 frames = r_num_math (core->num, input + 4);
		if (!frames || frames > 1000000) {
			R_LOG_ERROR ("Frame count must be between 1 and 1000000");
		} else {
			r_cons_break_push (ctx->cons, NULL, NULL);
			nes_run (nes, frames);
			nes_audio_flush (nes);
			r_cons_break_pop (ctx->cons);
		}
	} else if (!strcmp (input, "step") || r_str_startswith (input, "step ")) {
		ut64 count = input[4]? r_num_math (core->num, input + 5): 1;
		if (!count || count > 1000000) {
			R_LOG_ERROR ("Step count must be between 1 and 1000000");
		} else {
			RRegItem *pc = r_reg_get (core->anal->reg, "pc", R_REG_TYPE_ALL);
			if (!pc) {
				R_LOG_ERROR ("Missing NES program counter register");
				return (RCmdResult) {0};
			}
			r_cons_break_push (ctx->cons, NULL, NULL);
			while (count-- && !r_cons_is_breaked (ctx->cons) && nes_step (nes, pc)) {
			}
			nes_audio_flush (nes);
			r_cons_break_pop (ctx->cons);
		}
	} else if (r_str_startswith (input, "keys ")) {
		const ut64 keys = r_num_math (core->num, input + 5);
		if (keys > UT8_MAX) {
			R_LOG_ERROR ("Controller mask must be between 0 and 255");
		} else {
			nes->held = keys;
		}
	} else if (!strcmp (input, "status")) {
		r_cons_printf (ctx->cons, "pc=%04"PFMT64x" cycles=%"PFMT64u" frames=%"PFMT64u
			" polls=%"PFMT64u" last=%02x ppu=%02x/%02x vt=%02x/%02x scrambled=%d prg=%06x,%06x,%06x,%06x audio=%"PFMT64u" audio_offset=%u\n",
			r_reg_getv (core->anal->reg, "pc"), nes->cycles, nes->ppu.frames, nes->polls,
			nes->pad1_last, nes->ppu.ctrl, nes->ppu.mask, nes->mapper.video[0], nes->mapper.video[8],
			nes->mapper.scrambled, nes->mapper.prg[0], nes->mapper.prg[1], nes->mapper.prg[2], nes->mapper.prg[3],
			nes->audio_bytes, (unsigned)(nes->audio_bytes % NES_AUDIO_SIZE));
	} else if (!strcmp (input, "screen")) {
		char *screen = r_cons_image (nes->ppu.pixels, NES_FRAME_SIZE, NES_WIDTH, nes_image_mode (nes), 3);
		if (screen) {
			r_cons_println (ctx->cons, screen);
			free (screen);
		}
	} else {
		R_LOG_ERROR ("Unknown NES command. See r2nes?");
	}
	return (RCmdResult) {0};
}

static bool nes_core_fini(RCorePluginSession *session) {
	REsil *esil = &session->core->esil.esil;
	if (esil->libstore) {
		r_esil_plugin_del (esil, "nes");
	}
	return true;
}

RCorePlugin r_core_plugin_nes = {
	.meta = {
		.name = "r2nes",
		.desc = "NES and VT OneBus emulator",
		.license = "LGPL-3.0-only",
	},
	.command = "r2nes",
	.call_ctx = nes_call,
	.fini = nes_core_fini,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_nes,
	.version = R2_VERSION,
	.abiversion = R2_ABIVERSION,
};
#endif
