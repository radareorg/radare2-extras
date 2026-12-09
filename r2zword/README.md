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
| pd:wd  # Dump the raw JSON answer of zword
| pd:wj  # Dump the decompiled function as JSON annotated code
| pd:wo  # Decompile the current function side by side with offsets
```

`pdw` decompiles the function that contains the current offset. When r2 has
analyzed a function there, its start address is used; otherwise zword finds
the containing function on its own, so no analysis is needed.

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
directory to be private to the user. The plugin creates it with mode 0700.

## Limitations

* The binary must be loaded from a file on disk.
* Rebased binaries (`-B`, `obr`) are supported, but addresses that zword
  prints inside comments are the ones of the original file.
* For universal (fat) Mach-O files, extract the slice first with
  `lipo -thin <arch>`.
