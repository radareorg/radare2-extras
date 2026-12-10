# r2zword

Decompile functions in radare2 with [zword](https://github.com/sai2fast/zword),
the same way [r2ghidra](https://github.com/radareorg/r2ghidra) exposes Ghidra
through `pdg`.

The plugin runs the `zword` command-line tool on the binary loaded in r2 and
turns its pseudocode, line addresses and token provenance into r2 annotated
code, so syntax highlighting, offsets, comments and the JSON output used by
frontends like iaito all work.

## Install

```sh
r2pm -ci r2zword
```

This also installs the `zword` executable through the `zword` package, which
needs Rust 1.98 or newer to build. To use a zword executable installed
elsewhere, set `e zword.bin=/path/to/zword`.

To build from this directory instead:

```sh
make
make user-install
```

## Usage

```
[0x00001168]> pdw?
Usage: pdw [*adjo]  # zword decompiler plugin (alias: pd:w)
| pd:w   # Decompile the function at the current offset with zword
| pd:w*  # Decompiled code is returned to r2 as comments
| pd:wa  # Side by side two column disasm and decompilation
| pd:wd  # Dump the raw JSON reply of a single zword call
| pd:wj  # Dump the decompiled function as JSON annotated code
| pd:wo  # Decompile the current function side by side with offsets
```

`pdw` decompiles the function that contains the current offset. When r2 has
analyzed a function there, zword decompiles from r2's function start
(`--assume-entry`) and skips building its own function index. Otherwise zword
finds the containing function on its own, so no analysis is needed.

The first time zword sees a binary without an r2 function at the offset, it
may need several calls to prepare its function index. `pdw` retries and shows
the progress; press ^C to stop, and the next `pdw` resumes where it left off.
Output is only printed once every page of the function has been read, so a
failure never produces a truncated decompilation.

Use zword as the default decompiler for `pdc`, visual mode and iaito:

```
e cmd.pdc=pdw
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `zword.bin` | `zword` | Path to the zword executable |
| `zword.store` | `~/.cache/radare2/zword` | Directory where zword keeps its analysis store |

zword imports a copy of every analyzed binary into its store and requires that
directory to be private to the user. zword creates a missing store with mode
0700 itself.

## Sandbox

`pdw` runs the zword executable, so with `cfg.sandbox` enabled it needs the
`exec` grain. zword reads the binary and the store itself, so no file or disk
permissions are needed:

```
e cfg.sandbox.grain=exec
e cfg.sandbox=true
```

With r2mcp's shell client, start the session with `r2cli -d pdw -g exec,socket`.

## Limitations

* The binary must be loaded from a file on disk.
* Rebased binaries (`-B`, `obr`) are supported, but addresses that zword
  prints inside comments are the ones of the original file.
* For universal (fat) Mach-O files, extract the slice first with
  `lipo -thin <arch>`.
