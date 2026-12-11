# r2revng

Install the radare2 plugin with `r2pm -i r2revng`. This also installs its
`revng` CLI dependency. For standalone CLI use, run `r2pm -i revng`.

The CLI runs natively on Linux x86-64. macOS and other Linux architectures use
the `revng/revng` Linux x86-64 image and need a running Docker engine.

```sh
r2pm -r revng --version
r2 -A ./compiled.bin
```

| radare2 command | Output |
| --- | --- |
| `pd:r` | C for the current function |
| `pd:rj` | JSON with the current function's C |
| `pd:rA` | C for the entire binary |
| `pd:r?` | Command help |

Set `e cmd.pdc=pd:r` to use rev.ng for `pdc` and `pdcj`. The plugin analyzes
the original binary on disk and finds functions by file offset, so it can
match functions after rebasing. It reports when rev.ng could not recover a
function at the selected offset.

For direct CLI calls through Docker, use paths relative to the current
directory. To run the standalone Docker filter, run `make` here, then:

```sh
docker run --rm --platform linux/amd64 -i revng:0.1 < compiled.bin > decompiled.c
```
