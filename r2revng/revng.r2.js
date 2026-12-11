(() => {
    const help = [
        "pd:r   Decompile the function at the current seek",
        "pd:rj  Decompile the function as JSON",
        "pd:rA  Decompile the entire binary",
        "pd:r?  Show this help",
    ].join("\n");

    function quote(value) {
        return "'" + value.replace(/'/g, "'\\''") + "'";
    }

    function decompile(command) {
        const info = r2.cmdj("ij");
        const file = info && info.core && info.core.file;
        if (!file || file.includes("://")) {
            throw new Error("Open a local binary file first");
        }

        let offset = "all";
        if (command !== "pd:rA") {
            const functions = r2.cmdj("afij");
            const address = r2.cmd(functions && functions.length ? "?v $FB" : "?v $$").trim();
            if (!/^0x[0-9a-f]+$/i.test(address)) {
                throw new Error("Cannot determine the current function address");
            }
            if (r2.cmd("e io.va").trim() === "true") {
                const map = r2.cmdj("om.j @ " + address);
                if (!map || map.fd !== info.core.fd) {
                    throw new Error("Seek to a function backed by the current binary");
                }
            }
            offset = r2.cmd("?p @ " + address).trim();
            if (!/^0x[0-9a-f]+$/i.test(offset)) {
                throw new Error("Cannot map the function to a file offset");
            }
        }

        const bindir = r2.syscmds("r2pm -H R2PM_BINDIR").trim();
        if (!bindir) {
            throw new Error("Cannot locate the r2pm bin directory");
        }
        const args = [bindir + "/revng", "--r2-decompile", file, offset];
        const code = r2.syscmds(args.map(quote).join(" "));
        if (!code.trim()) {
            throw new Error("Decompilation returned no code");
        }
        r2.log(command === "pd:rj" ? JSON.stringify({ code, annotations: [] }) : code.trimEnd());
    }

    r2.unload("core", "revng");
    r2.plugin("core", () => ({
        name: "revng",
        desc: "rev.ng decompiler",
        call(input) {
            const command = input.trim();
            switch (command) {
            case "pd:?":
            case "pd:r?":
                r2.log(help);
                break;
            case "pd:r":
            case "pd:rj":
            case "pd:rA":
                try {
                    decompile(command);
                } catch (error) {
                    console.error("revng: " + error.message);
                }
                break;
            default:
                return false;
            }
            // Let the other decompilers add their entries to the shared help.
            return command !== "pd:?";
        },
    }));
})();
