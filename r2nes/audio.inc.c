/* radare2 - LGPL - Copyright 2026 - pancake */

static void nes_audio_flush_pending(Nes *nes) {
	if (!nes->audio_pending) {
		return;
	}
	const unsigned offset = nes->audio_bytes % NES_AUDIO_SIZE;
	const unsigned first = R_MIN (nes->audio_pending, NES_AUDIO_SIZE - offset);
	r_io_fd_write_at (nes->core->io, nes->audio_fd, offset, nes->audio_samples, first);
	if (first < nes->audio_pending) {
		r_io_fd_write_at (nes->core->io, nes->audio_fd, 0, nes->audio_samples + first, nes->audio_pending - first);
	}
	nes->audio_bytes += nes->audio_pending;
	nes->audio_pending = 0;
}

static void nes_audio_sync(Nes *nes) {
	unsigned cycles = nes->cycles - nes->audio_cycles;
	nes->audio_cycles = nes->cycles;
	NesApu *apu = &nes->apu;
	while (cycles) {
		const unsigned span = R_MIN (cycles, R_MIN (apu->sample_timer, apu->frame_timer));
		cycles -= span;
		nes_apu_advance (apu, span);
		apu->frame_timer -= span;
		if (!apu->frame_timer) {
			nes_apu_frame_tick (apu);
		}
		apu->sample_phase += span * NES_AUDIO_RATE;
		apu->sample_timer -= span;
		if (!apu->sample_timer) {
			apu->sample_phase -= NES_NTSC_CPU_HZ;
			apu->sample_timer = (NES_NTSC_CPU_HZ - apu->sample_phase + NES_AUDIO_RATE - 1) / NES_AUDIO_RATE;
			r_write_le16 (nes->audio_samples + nes->audio_pending, nes_apu_sample (apu));
			nes->audio_pending += 2;
			if (nes->audio_pending == sizeof (nes->audio_samples)) {
				nes_audio_flush_pending (nes);
			}
		}
	}
}

static void nes_audio_flush(Nes *nes) {
	nes_audio_sync (nes);
	nes_audio_flush_pending (nes);
}

static bool nes_audio_start(Nes *nes) {
	RCore *core = nes->core;
	RListIter *iter;
	RCorePluginSession *session;
	r_list_foreach (core->rcmd->libstore->plugins, iter, session) {
		if (strcmp (session->plugin->meta.name, "audio")) {
			continue;
		}
		char *help = r_core_cmd_str (core, "auq?");
		const bool streaming = help && strstr (help, "auqi ");
		free (help);
		if (!streaming) {
			R_LOG_WARN ("Update r2au for NES audio playback (auq?)");
			return false;
		}
		core->num->value = 0;
		r_core_call (core, "auqi " STRINGIFY (NES_AUDIO_RATE) " 16 1");
		return core->num->value == 1;
	}
	return false;
}

static bool nes_audio_submit(Nes *nes, ut64 *consumed) {
	// If playback falls behind, the ring contains only its most recent samples.
	if (nes->audio_bytes - *consumed > NES_AUDIO_SIZE) {
		*consumed = nes->audio_bytes - NES_AUDIO_SIZE;
	}
	while (*consumed < nes->audio_bytes) {
		const unsigned offset = *consumed % NES_AUDIO_SIZE;
		const unsigned available = R_MIN (nes->audio_bytes - *consumed, NES_AUDIO_SIZE - offset);
		const unsigned length = R_MIN (available, 4096);
		r_core_callf (nes->core, "auq 0x%x %u", NES_AUDIO_BUFFER + offset, length);
		if (nes->core->num->value != length) {
			char *status = r_core_cmd_str (nes->core, "auqs");
			free (status);
			return nes->core->num->value != UT64_MAX;
		}
		*consumed += length;
	}
	return true;
}
