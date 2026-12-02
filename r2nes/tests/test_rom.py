"""Boot the user's raw dump, move the menu selection, and start Pobble."""

import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


WIDTH = 256
HEIGHT = 240
FRAME_SIZE = WIDTH * HEIGHT * 3
AUDIO_SIZE = 32768


def red_pixels(frame, top):
    count = 0
    for y in range(top, top + 12):
        for x in range(39, 54):
            offset = (y * WIDTH + x) * 3
            red, green, blue = frame[offset:offset + 3]
            count += red > max(green, blue) + 60
    return count


def main():
    plugin, rom = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as output:
        menu = Path(output) / "menu.rgb"
        down = Path(output) / "down.rgb"
        game = Path(output) / "game.rgb"
        menu_audio = Path(output) / "menu.pcm"
        game_audio = Path(output) / "game.pcm"
        commands = "; ".join((
            "ombq", "oqq",
            "r2nes", "r2nes status",
            "r2nes run 100", "r2nes status",
            f"wtf {menu} {FRAME_SIZE} @nes.framebuffer",
            f"wtf {menu_audio} {AUDIO_SIZE} @nes.audio",
            "r2nes keys 32", "r2nes run 4", "r2nes status",
            "r2nes keys 0", "r2nes run 10",
            f"wtf {down} {FRAME_SIZE} @nes.framebuffer",
            "r2nes keys 16", "r2nes run 4",
            "r2nes keys 0", "r2nes run 8",
            "r2nes keys 8", "r2nes run 6", "r2nes status",
            "r2nes keys 0", "r2nes run 180", "r2nes status",
            f"wtf {game} {FRAME_SIZE} @nes.framebuffer",
            f"wtf {game_audio} {AUDIO_SIZE} @nes.audio",
            "r2nes-", "ombq", "oqq",
        ))
        run = subprocess.run(
            [os.environ.get("R2", "r2"), "-N", "-n", "-q",
             "-i", str(plugin), "-c", commands, str(rom)],
            capture_output=True, text=True, timeout=45, check=True,
        )
        assert "ERROR:" not in run.stderr, run.stderr
        status = [
            dict(re.findall(r"(\w+)=([^ ]+)", line))
            for line in run.stdout.splitlines()
            if line.startswith("pc=")
        ]
        reset, boot, pressed_down, pressed_start, launched = status
        assert reset["pc"] == "efd0" and reset["scrambled"] == "1", status
        assert int(boot["polls"]) > 0 and boot["vt"] == "86/00", boot
        assert pressed_down["last"] == "20", pressed_down
        assert pressed_start["last"] == "08", pressed_start
        assert launched["scrambled"] == "0" and launched["prg"] != boot["prg"], launched
        numbers = [line for line in run.stdout.splitlines() if line.isdecimal()]
        assert len(numbers) == 4 and numbers[:2] == numbers[2:], run.stdout
        menu_frame, down_frame, game_frame = (path.read_bytes() for path in (menu, down, game))
        assert all(len(frame) == FRAME_SIZE for frame in (menu_frame, down_frame, game_frame))
        assert red_pixels(menu_frame, 41) > red_pixels(down_frame, 41) + 10
        assert red_pixels(down_frame, 57) > red_pixels(menu_frame, 57) + 10
        assert len({game_frame[i:i + 3] for i in range(0, FRAME_SIZE, 3)}) > 4
        assert int(reset["audio"]) == 0, reset
        for state, path in ((boot, menu_audio), (launched, game_audio)):
            samples = int(state["cycles"]) * 44100 // 1789773
            assert int(state["audio"]) == samples * 2, state
            assert int(state["audio_offset"]) == samples * 2 % AUDIO_SIZE, state
            pcm = path.read_bytes()
            assert len(pcm) == AUDIO_SIZE
            levels = {value for (value,) in struct.iter_unpack("<h", pcm)}
            assert len(levels) > 100 and min(levels) < -100 and max(levels) > 100, path
        print("Booted the 118-in-1 menu, moved Down, and launched Pobble. Verified PCM in both.")


if __name__ == "__main__":
    main()
