/* radare2 - LGPL - Copyright 2026 - pancake */

#define NES_AUDIO_RATE 44100
#define NES_APU_FRAME_DELAY 7457

typedef struct {
	ut8 control, length, envelope, divider;
	bool restart;
} NesApuVolume;

typedef struct {
	NesApuVolume volume;
	ut16 period, timer;
	ut8 phase, sweep, sweep_divider;
	bool sweep_reload;
} NesApuPulse;

typedef struct {
	NesApuPulse pulse[2];
	NesApuVolume noise;
	ut16 noise_period, noise_timer, noise_shift;
	ut16 triangle_period, triangle_timer;
	ut8 triangle_control, triangle_length, triangle_linear, triangle_phase;
	bool noise_short, triangle_reload;
	ut8 enabled, frame_mode, frame_step;
	ut16 frame_timer, sample_timer;
	unsigned sample_phase;
	bool frame_irq;
	int dc_level;
} NesApu;

static const ut8 nes_apu_lengths[] = {
	10, 254, 20, 2, 40, 4, 80, 6, 160, 8, 60, 10, 14, 12, 26, 14,
	12, 16, 24, 18, 48, 20, 96, 22, 192, 24, 72, 26, 16, 28, 32, 30,
};

static const ut16 nes_apu_noise_periods[] = {
	4, 8, 16, 32, 64, 96, 128, 160, 202, 254, 380, 508, 762, 1016, 2034, 4068,
};

static void nes_apu_init(NesApu *apu) {
	apu->noise_shift = 1;
	apu->noise_period = nes_apu_noise_periods[0];
	apu->frame_timer = NES_APU_FRAME_DELAY;
	apu->sample_timer = (NES_NTSC_CPU_HZ + NES_AUDIO_RATE - 1) / NES_AUDIO_RATE;
	apu->triangle_phase = 15;
}

static int nes_apu_sweep_target(const NesApuPulse *pulse, int channel) {
	const int delta = pulse->period >> (pulse->sweep & 7);
	return pulse->period + ((pulse->sweep & 8)? -delta - !channel: delta);
}

static void nes_apu_envelope(NesApuVolume *volume) {
	if (volume->restart) {
		volume->restart = false;
		volume->envelope = 15;
	} else if (volume->divider) {
		volume->divider--;
		return;
	} else if (volume->envelope || (volume->control & 0x20)) {
		volume->envelope = (volume->envelope - 1) & 15;
	}
	volume->divider = volume->control & 15;
}

static void nes_apu_frame_clock(NesApu *apu, bool half) {
	int channel;
	for (channel = 0; channel < 2; channel++) {
		NesApuPulse *pulse = &apu->pulse[channel];
		nes_apu_envelope (&pulse->volume);
		if (!half) {
			continue;
		}
		if (pulse->volume.length && !(pulse->volume.control & 0x20)) {
			pulse->volume.length--;
		}
		const int target = nes_apu_sweep_target (pulse, channel);
		if (!pulse->sweep_divider && (pulse->sweep & 0x80) && (pulse->sweep & 7)
				&& pulse->period >= 8 && target >= 0 && target <= 0x7ff) {
			pulse->period = target;
		}
		if (!pulse->sweep_divider || pulse->sweep_reload) {
			pulse->sweep_divider = (pulse->sweep >> 4) & 7;
			pulse->sweep_reload = false;
		} else {
			pulse->sweep_divider--;
		}
	}
	nes_apu_envelope (&apu->noise);
	if (apu->triangle_reload) {
		apu->triangle_linear = apu->triangle_control & 0x7f;
	} else if (apu->triangle_linear) {
		apu->triangle_linear--;
	}
	if (!(apu->triangle_control & 0x80)) {
		apu->triangle_reload = false;
		if (half && apu->triangle_length) {
			apu->triangle_length--;
		}
	}
	if (half && apu->noise.length && !(apu->noise.control & 0x20)) {
		apu->noise.length--;
	}
}

static void nes_apu_frame_tick(NesApu *apu) {
	const ut8 step = apu->frame_step;
	nes_apu_frame_clock (apu, step & 1);
	apu->frame_step = (step + 1) & 3;
	apu->frame_timer = step == 0? 7456: 7458;
	if ((apu->frame_mode & 0x80) && step == 2) {
		apu->frame_timer = 14910;
	}
	if (step == 3 && !(apu->frame_mode & 0xc0)) {
		apu->frame_irq = true;
	}
}

static void nes_apu_write(NesApu *apu, ut16 addr, ut8 value) {
	const ut8 length = nes_apu_lengths[value >> 3];
	if (addr < 0x4008) {
		const int channel = (addr >> 2) & 1;
		NesApuPulse *pulse = &apu->pulse[channel];
		switch (addr & 3) {
		case 0:
			pulse->volume.control = value;
			break;
		case 1:
			pulse->sweep = value;
			pulse->sweep_reload = true;
			break;
		case 2:
			pulse->period = (pulse->period & 0x700) | value;
			break;
		case 3:
			pulse->period = (pulse->period & 0xff) | ((value & 7) << 8);
			if (apu->enabled & (1 << channel)) {
				pulse->volume.length = length;
			}
			pulse->phase = 0;
			pulse->volume.restart = true;
			break;
		}
		return;
	}
	switch (addr) {
	case 0x4008:
		apu->triangle_control = value;
		break;
	case 0x400a:
		apu->triangle_period = (apu->triangle_period & 0x700) | value;
		break;
	case 0x400b:
		apu->triangle_period = (apu->triangle_period & 0xff) | ((value & 7) << 8);
		if (apu->enabled & 4) {
			apu->triangle_length = length;
		}
		apu->triangle_reload = true;
		break;
	case 0x400c:
		apu->noise.control = value;
		break;
	case 0x400e:
		apu->noise_short = value & 0x80;
		apu->noise_period = nes_apu_noise_periods[value & 15];
		break;
	case 0x400f:
		if (apu->enabled & 8) {
			apu->noise.length = length;
		}
		apu->noise.restart = true;
		break;
	case 0x4015:
		apu->enabled = value & 15;
		if (!(value & 1)) {
			apu->pulse[0].volume.length = 0;
		}
		if (!(value & 2)) {
			apu->pulse[1].volume.length = 0;
		}
		if (!(value & 4)) {
			apu->triangle_length = 0;
		}
		if (!(value & 8)) {
			apu->noise.length = 0;
		}
		break;
	case 0x4017:
		apu->frame_mode = value;
		apu->frame_step = 0;
		apu->frame_timer = NES_APU_FRAME_DELAY;
		if (value & 0x40) {
			apu->frame_irq = false;
		}
		if (value & 0x80) {
			nes_apu_frame_clock (apu, true);
		}
		break;
	}
}

static ut8 nes_apu_status(NesApu *apu) {
	const ut8 status = (!!apu->pulse[0].volume.length) | ((!!apu->pulse[1].volume.length) << 1)
		| ((!!apu->triangle_length) << 2) | ((!!apu->noise.length) << 3) | (apu->frame_irq? 0x40: 0);
	apu->frame_irq = false;
	return status;
}

static inline unsigned nes_apu_timer(ut16 *timer, unsigned period, unsigned cycles) {
	if (cycles < *timer) {
		*timer -= cycles;
		return 0;
	}
	cycles -= *timer;
	*timer = period - (cycles % period);
	return 1 + cycles / period;
}

static inline void nes_apu_advance(NesApu *apu, unsigned cycles) {
	int channel;
	for (channel = 0; channel < 2; channel++) {
		NesApuPulse *pulse = &apu->pulse[channel];
		const unsigned ticks = nes_apu_timer (&pulse->timer, (pulse->period + 1) * 2, cycles);
		pulse->phase = (pulse->phase + ticks) & 7;
	}
	const unsigned triangle_ticks = nes_apu_timer (&apu->triangle_timer, apu->triangle_period + 1, cycles);
	if (apu->triangle_length && apu->triangle_linear) {
		apu->triangle_phase = (apu->triangle_phase + triangle_ticks) & 31;
	}
	unsigned noise_ticks = nes_apu_timer (&apu->noise_timer, apu->noise_period, cycles);
	const int tap = apu->noise_short? 6: 1;
	while (noise_ticks--) {
		const unsigned feedback = (apu->noise_shift ^ (apu->noise_shift >> tap)) & 1;
		apu->noise_shift = (apu->noise_shift >> 1) | (feedback << 14);
	}
}

static inline int nes_apu_volume(const NesApuVolume *volume) {
	return (volume->control & 0x10)? volume->control & 15: volume->envelope;
}

static st16 nes_apu_sample(NesApu *apu) {
	static const ut8 duty[] = { 0x02, 0x06, 0x1e, 0xf9 };
	int pulses = 0;
	int channel;
	for (channel = 0; channel < 2; channel++) {
		const NesApuPulse *pulse = &apu->pulse[channel];
		if (pulse->volume.length && pulse->period >= 8 && nes_apu_sweep_target (pulse, channel) <= 0x7ff
				&& (duty[pulse->volume.control >> 6] & (1 << pulse->phase))) {
			pulses += nes_apu_volume (&pulse->volume);
		}
	}
	const int noise = (apu->noise.length && !(apu->noise_shift & 1))? nes_apu_volume (&apu->noise): 0;
	const int phase = apu->triangle_phase;
	const int triangle = phase < 16? 15 - phase: phase - 16;
	const int tnd = 3 * triangle + 2 * noise;
	// NES mixer approximation, scaled to signed 16-bit PCM after DC removal.
	const int mix = 3130000 * pulses / (8128 + 100 * pulses) + 5363139 * tnd / (24329 + 100 * tnd);
	apu->dc_level += (mix * 256 - apu->dc_level) / 128;
	return mix - apu->dc_level / 256;
}
