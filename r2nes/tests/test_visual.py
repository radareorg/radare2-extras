"""Exercise the RGB display and keyboard in a pseudoterminal."""

import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time


def main():
    plugin, rom = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 90, 0, 0))
        proc = subprocess.Popen(
            [os.environ.get("R2", "r2"), "-N", "-n", "-e", "scr.color=3",
             "-i", str(plugin), "-c", "r2nes play", str(rom)],
            stdin=slave, stdout=slave, stderr=slave,
            env={**os.environ, "TERM": "xterm-256color"},
        )
    finally:
        os.close(slave)
    data = bytearray()

    def pump():
        if select.select([master], [], [], 0.1)[0]:
            try:
                data.extend(os.read(master, 16384))
            except OSError as err:
                if err.errno != errno.EIO:
                    raise

    def wait(pattern):
        deadline = time.monotonic() + 15
        while not re.search(pattern, data) and time.monotonic() < deadline:
            pump()
        assert re.search(pattern, data), bytes(data[-1500:])

    try:
        wait(rb"frame=[89][0-9] keys=00")
        assert b"\x1b[38;2;" in data
        os.write(master, b"j")
        wait(rb"frame=\d+ keys=20")
        os.write(master, b"q")
        wait(rb"\x1b\[\?25h")
        os.write(master, b"r2nes status\nq\n")
        wait(rb"pc=[0-9a-f]{4} cycles=\d+ frames=\d+ polls=\d+ last=[0-9a-f]{2}")
        deadline = time.monotonic() + 10
        while proc.poll() is None and time.monotonic() < deadline:
            pump()
        assert proc.poll() == 0, bytes(data[-1000:])
        print("Rendered RGB frames, accepted Down, and restored the terminal on exit.")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)


if __name__ == "__main__":
    main()
