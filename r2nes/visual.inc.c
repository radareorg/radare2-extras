/* radare2 - LGPL - Copyright 2026 - pancake */

#define NES_AUDIO_PRIME_MS 150

static int nes_image_mode(const Nes *nes) {
	const int color = r_config_get_i (nes->core->config, "scr.color");
	return color >= 3? 'r': color == 2? '2': color? 'A': 'a';
}

static char *nes_scaled_frame(const Nes *nes, int cols, int rows) {
	const int mode = nes_image_mode (nes);
	const int height_limit = (mode == 'a')? rows: rows * 2;
	int width = R_MIN (NES_WIDTH, cols);
	int height = R_MIN (NES_HEIGHT, height_limit);
	if (width * NES_HEIGHT < height * NES_WIDTH) {
		height = R_MAX (1, width * NES_HEIGHT / NES_WIDTH);
	} else {
		width = R_MAX (1, height * NES_WIDTH / NES_HEIGHT);
	}
	if (height > 1) {
		height &= ~1;
	}
	ut8 *scaled = malloc (width * height * 3);
	if (!scaled) {
		return NULL;
	}
	int x, y;
	for (y = 0; y < height; y++) {
		const int y0 = y * NES_HEIGHT / height;
		const int y1 = (y + 1) * NES_HEIGHT / height;
		for (x = 0; x < width; x++) {
			const int x0 = x * NES_WIDTH / width;
			const int x1 = (x + 1) * NES_WIDTH / width;
			const int size = (x1 - x0) * (y1 - y0);
			unsigned red = 0, green = 0, blue = 0;
			int sx, sy;
			for (sy = y0; sy < y1; sy++) {
				const ut8 *pixel = nes->ppu.pixels + (sy * NES_WIDTH + x0) * 3;
				for (sx = x0; sx < x1; sx++, pixel += 3) {
					red += pixel[0];
					green += pixel[1];
					blue += pixel[2];
				}
			}
			ut8 *out = scaled + (y * width + x) * 3;
			out[0] = red / size;
			out[1] = green / size;
			out[2] = blue / size;
		}
	}
	char *text = r_cons_image (scaled, width * height * 3, width, mode, 3);
	free (scaled);
	return text;
}

static int nes_visual_button(int key) {
	switch (key) {
	case 'a': return 0;
	case 's': return 1;
	case 'd': return 2;
	case 'f': return 3;
	case 'k': return 4;
	case 'j': return 5;
	case 'h': return 6;
	case 'l': return 7;
	}
	return -1;
}

static bool nes_visual_input(Nes *nes, ut64 release[8], ut64 hold_us, ut32 wait_ms) {
	RCons *cons = nes->core->cons;
	int key = r_cons_readchar_timeout (cons, wait_ms);
	while (key > 0) {
		if (key == 'q' || key == 3 || key == 4) {
			return false;
		}
		const int bit = nes_visual_button (key);
		if (bit >= 0) {
			release[bit] = r_time_now_mono () + hold_us;
		}
		key = r_cons_readchar_timeout (cons, 0);
	}
	const ut64 now = r_time_now_mono ();
	nes->held = 0;
	int bit;
	for (bit = 0; bit < 8; bit++) {
		if (now < release[bit]) {
			nes->held |= 1U << bit;
		}
	}
	return true;
}

static void nes_play(Nes *nes, ut64 hold_ms) {
	RCore *core = nes->core;
	RCons *cons = core->cons;
	if (!r_cons_is_interactive (cons)) {
		R_LOG_ERROR ("NES play mode requires an interactive terminal");
		return;
	}
	nes_audio_flush (nes);
	ut64 audio_consumed = nes->audio_bytes;
	bool audio = nes_audio_start (nes);
	bool priming = audio;
	const bool previous_vmode = core->vmode;
	const bool mouse = cons->mouse;
	const bool cup = !previous_vmode && r_cons_set_cup (true);
	const ut64 hold_us = hold_ms * 1000;
	ut64 release[8] = {0};
	core->vmode = true;
	r_cons_enable_mouse (cons, false);
	r_cons_set_raw (cons, true);
	r_cons_show_cursor (cons, false);
	r_cons_break_push (cons, NULL, NULL);
	r_cons_clear (cons);
	ut64 next_render = 0;
	ut64 start_time = r_time_now_mono ();
	ut64 start_cycle = nes->cycles;
	ut32 wait_ms = 0;
	while (!r_cons_is_breaked (cons) && nes_visual_input (nes, release, hold_us, wait_ms)) {
		const ut64 start = r_time_now_mono ();
		if (!nes_run (nes, 1)) {
			break;
		}
		nes_audio_flush (nes);
		// Prime the queue before pacing playback against the host clock.
		if (priming && nes->audio_bytes - audio_consumed >= NES_AUDIO_RATE * 2 * NES_AUDIO_PRIME_MS / 1000) {
			priming = false;
			start_time = r_time_now_mono ();
			start_cycle = nes->cycles;
		}
		if (audio && !priming && !nes_audio_submit (nes, &audio_consumed)) {
			R_LOG_WARN ("NES audio playback stopped");
			r_core_call (core, "auq-");
			audio = false;
		}
		if (start >= next_render) {
			int rows;
			const int cols = r_cons_get_size (cons, &rows);
			if (cols > 1 && rows > 3) {
				char *screen = nes_scaled_frame (nes, cols, rows - 2);
				if (!screen) {
					break;
				}
				r_cons_gotoxy (cons, 1, 1);
				r_cons_println (cons, "r2nes | hjkl move | a/s A/B | d Select | f Start | q quit");
				r_cons_print (cons, screen);
				r_cons_printf (cons, "frame=%"PFMT64u" keys=%02x\n", nes->ppu.frames, nes->held);
				r_cons_visual_flush (cons);
				free (screen);
			}
			next_render = start + 33333;
		}
		const ut64 now = r_time_now_mono ();
		const ut64 deadline = start_time + (nes->cycles - start_cycle) * 1000000 / NES_NTSC_CPU_HZ;
		wait_ms = !priming && deadline > now? (deadline - now) / 1000: 0;
	}
	r_cons_break_pop (cons);
	nes_audio_flush (nes);
	if (audio) {
		r_core_call (core, "auq-");
	}
	nes->held = 0;
	r_cons_set_raw (cons, previous_vmode);
	r_cons_show_cursor (cons, true);
	if (cup) {
		r_cons_set_cup (false);
	}
	r_cons_enable_mouse (cons, mouse);
	core->vmode = previous_vmode;
}
