# r2nes

An ESIL-based NES/VT OneBus emulator in radare2 for the SY-517 rev 1.1
118-in-1 handheld dump. It loads the raw SPI flash directly and starts the
firmware at its power-on vector. Pass your own dump as input.

## Build and play

Use the matching radare2 build and `r_core` headers and libraries. The 6502
backend needs the Ricoh 2A03 profile, the reset/NMI/IRQ ESIL handlers, and the
instruction cycle metadata.

```sh
make -j2
r2 -N -n -i ./core_nes.dylib ~/tmp/famiclone/w25q64jv_dump.bin
```

Use `core_nes.so` on Linux. For sound, install `r2au` with
`r2pm -ci r2au` and check for the asynchronous playback commands with
`auq?`. Inside radare2:

```r2
e scr.color=3
r2nes play
```

| Key | NES button |
| --- | --- |
| `h j k l` | Left, Down, Up, Right |
| `a s` | A, B |
| `d f` | Select, Start |
| `q` or Ctrl-C | Leave play mode |

Play mode fits the 256×240 image to the terminal. Keys are held for 180 ms
per press or repeat. Set a different duration with `r2nes play 250`.
When `r2au` is loaded, play mode opens a mono 44.1 kHz PCM stream.
Leaving play mode releases the audio device and buttons and preserves the
emulator state.

## Inspection

```r2
r2nes
r2nes run 100
r2nes status
r2nes keys 32
r2nes run 4
r2nes keys 0
r2nes step
ar
om
r2nes screen
```

`r2nes` resets, `r2nes run N` advances video frames, and `r2nes step N`
advances CPU instructions or interrupt entries with peripheral timing.
Use these commands to execute the firmware, including during opcode
scrambling. `r2nes-` closes the emulator and restores the source I/O bank.
The overlay maps expose RAM and the current raw PRG windows. A filename
opened with `-n` is used as the source, and the firmware is read-only.

Button masks are A=1, B=2, Select=4, Start=8, Up=16, Down=32, Left=64,
Right=128. The framebuffer is row-major RGB24, 184320 bytes at
`nes.framebuffer` (`0x10000`).

```r2
e hex.cols=256
pri @nes.framebuffer!184320
wtf /tmp/nes.rgb 184320 @nes.framebuffer
```

The sound buffer `nes.audio` (`0x40000`) holds the latest 32768 bytes of
signed little-endian 16-bit mono PCM. `r2nes status` reports the total
bytes produced (`audio`) and the next write position (`audio_offset`).
After the buffer wraps, read from that position to the end and then from
the beginning to that position for chronological samples.

## Board and coverage

The supplied flash resets to CPU `$EFD0` from flash `0x07EFD0` with
opcode data bits 5 and 6 swapped. The firmware switches opcode decoding
via `$4169` and uses VT `$41xx` registers and MMC3-compatible writes
to bank program and character data from the same flash. The renderer
handles the board's RGB555 palette, 2bpp and 4bpp tiles, scrolling,
sprites, and sprite/video DMA. It advances the PPU by scanline.

Verified on the supplied 8 MiB dump through menu navigation and launching
Pobble, including music from both. The APU handles the two pulse channels,
triangle, and noise used by this firmware. DMC samples, VT audio
extensions, LCD serial transfers, and some VT graphics modes are pending.
The emulator targets the raw flash layout of this board.

References: [VT03 datasheet](https://www.vrt.com.tw/old_site/admin/upload/datasheet/VT03%20Data%20Sheet%20RevisionA6_ENG.pdf),
[NES APU](https://www.nesdev.org/wiki/APU_registers),
[NES 2.0 mapper 256](https://www.nesdev.org/wiki/NES_2.0_Mapper_256),
[MAME VT OneBus reference](https://github.com/mamedev/mame/blob/master/src/mame/nintendo/nes_vt_soc.cpp).

```sh
make test ROM=~/tmp/famiclone/w25q64jv_dump.bin
make test-visual ROM=~/tmp/famiclone/w25q64jv_dump.bin
```
