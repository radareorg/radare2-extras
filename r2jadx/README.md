# r2jadx

r2jadx integrates JADX with radare2 for local DEX files. Install JADX with
`r2pm -ci jadx` and install the plugin with `make user-install`.

Open a DEX file, seek to a method, and select the decompiler with
`e cmd.pdc=pd:j`. The `pd:j` commands also work directly. Run `pd:j?` for
command help or `r2jadx?` for search, packages, imports, and cache commands.

| Command | Output |
| --- | --- |
| `pdc` | Java for the current method |
| `pdc*` | Reusable `CCu` commands for method comments |
| `pdca` | Java beside Dalvik disassembly, with instruction addresses |
| `pdcb` | Mapped Java statements for the current analyzed basic block |
| `pdcc` | Java source for the current class |
| `pdcj` | JSON with `code`, byte-indexed `annotations`, and iaito's `lines` |
| `pdcl [rows]` | Addressed Java from the current seek across methods |
| `pdco` | Java with instruction addresses |
| `pdct` | The current method's raw JADX JSON |

In iaito, select **r2jadx** in the Decompiler widget. The plugin's `pd:jj`
output supplies line offsets for navigation. Lines without a JADX instruction
mapping have a blank address in the addressed view.

Use `r2jadx -d*` to apply the method comments. Use `r2jadx -hl` and
`r2jadx -ll` for high- and low-level method output. JADX output is cached
next to the DEX in `<file>.d`. Use `r2jadx -C` to clear it if the DEX changes.
