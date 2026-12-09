import type { R2Info, R2JadxCodeLine, R2JadxContext } from "./types";
import {
	R2JADX_HELP,
	R2JADX_PDC_HELP,
	r2jadxConfig,
	r2jadxEvalConfig,
	r2jadxIsHelpArg,
	r2jadxListConfig,
} from "./config";
import { r2cmd, r2cmdj, r2error, r2log, r2plugin, r2unload } from "./r2api";
import {
	r2jadxClearCache,
	r2jadxDecompile,
	r2jadxFindMethod,
	r2jadxLinearMethods,
	r2jadxSearchClasses,
} from "./jadx";
import { r2jadxFormatOutput } from "./format";
import { r2jadxCommentCommands, r2jadxDisassembly, r2jadxJson, r2jadxMethodLines, r2jadxText } from "./method";
import { toPaddedHexString } from "./util";
import { r2jadxSearch } from "./search";

const pluginModes = new Set([ "C", "a", "ahl", "all", "cat", "ci", "cn", "dc", "dc*", "hl", "i", "ll", "p", "pi", "pl", "s", "x" ]);
const pdcModes = new Set([ "", "*", "=", "a", "b", "c", "j", "jb", "l", "o", "t" ]);

function currentDex(): { file: string, context: R2JadxContext } {
	const { core, bin } = r2cmdj<R2Info>("ij");
	if (!core?.file || (core.format ? core.format !== "dex" : !core.file.endsWith(".dex"))) {
		throw new Error("Open a local DEX file to use r2jadx");
	}
	const base = bin?.baddr && r2cmd("e io.va").trim() !== "false" ? bin.baddr : 0;
	return { file: core.file, context: { base, size: core.size, offset: parseInt(r2cmd("s")) - base } };
}

function printOutput(output: string, color = false): void {
	if (output.length > 0) {
		r2log(color ? r2jadxFormatOutput(output.replace(/\n$/, "")) : output.replace(/\n$/, ""));
	}
}

function r2jadxLinear(file: string, context: R2JadxContext, arg: string): string {
	if (arg && !/^(?:\d+|0x[\da-f]+)$/i.test(arg)) {
		throw new Error("Usage: pd:jl [rows]");
	}
	const rows = Number(arg) || parseInt(r2cmd("?v $r")) || 24;
	const lines: R2JadxCodeLine[] = [];
	for (const { method, start, end } of r2jadxLinearMethods(file, context)) {
		const body = r2jadxMethodLines(method, start, context.base, end);
		if (context.offset > start) {
			const seek = context.base + context.offset;
			let next = Infinity;
			let previous = context.base + start;
			for (const { offset } of body) {
				if (offset !== undefined) {
					if (offset >= seek) {
						next = Math.min(next, offset);
					} else {
						previous = Math.max(previous, offset);
					}
				}
			}
			const address = Number.isFinite(next) ? next : previous;
			body.splice(0, body.findIndex(({ offset }) => offset === address));
		}
		if (lines.length > 0) {
			lines.push({ str: "" });
		}
		for (const line of body.slice(0, rows - lines.length)) {
			lines.push(line);
		}
		if (lines.length >= rows) {
			break;
		}
	}
	return r2jadxText(lines, true);
}

function r2jadxPd(mode: string, arg = "", applyComments = false): void {
	if (!pdcModes.has(mode) || (arg && mode !== "l")) {
		r2log(R2JADX_PDC_HELP);
		return;
	}
	try {
		const { file, context } = currentDex();
		if (mode === "c") {
			printOutput(r2jadxDecompile(file, "dc", context), true);
			return;
		}
		if (mode === "l") {
			printOutput(r2jadxLinear(file, context, arg), true);
			return;
		}
		const match = r2jadxFindMethod(file, context);
		if (!match) {
			throw new Error("No JADX method at " + toPaddedHexString(context.offset + context.base, 8));
		}
		const { method, start, end } = match;
		const lines = r2jadxMethodLines(method, start, context.base, end, mode === "b" || mode === "jb");
		switch (mode) {
		case "*": {
			const commands = r2jadxCommentCommands(lines);
			if (applyComments) {
				commands.forEach(r2cmd);
			} else {
				printOutput(commands.join("\n"));
			}
			break;
		}
		case "=":
		case "a":
			printOutput(r2jadxDisassembly(lines, start + context.base, end + context.base), true);
			break;
		case "b": {
			const seek = context.offset + context.base;
			const blocks = r2cmdj<Array<{ addr: number, size: number }>>("afbj");
			const block = blocks?.find(({ addr, size }) => seek >= addr && seek < addr + size);
			if (!block) {
				throw new Error("No analyzed basic block at " + toPaddedHexString(seek, 8));
			}
			printOutput(r2jadxText(lines.filter(({ offset }) =>
				offset !== undefined && offset >= block.addr && offset < block.addr + block.size), false), true);
			break;
		}
		case "j":
		case "jb":
			r2log(r2jadxJson(lines));
			break;
		case "t":
			r2log(JSON.stringify(method, null, 2));
			break;
		default:
			printOutput(r2jadxText(lines, mode === "o" || r2jadxConfig.addr), true);
			break;
		}
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		if (mode === "j" || mode === "jb") {
			r2log(r2jadxJson([], message));
		} else {
			r2error(message);
		}
	}
}

function r2jadxMain(args: string): void {
	const [ first ] = args.split(/\s+/, 1);
	const arg = args.slice(first.length).trim();
	if (r2jadxIsHelpArg(first)) {
		r2log(R2JADX_HELP);
		return;
	}
	if (first === "-e") {
		if (arg) {
			r2jadxEvalConfig(arg);
		} else {
			r2jadxListConfig();
		}
		return;
	}
	switch (first) {
	case "-d": return r2jadxPd("");
	case "-d*": return r2jadxPd("*", "", true);
	case "-da": return r2jadxPd("a");
	case "-dj": return r2jadxPd("j");
	case "-do": return r2jadxPd("o");
	}
	const mode = first.slice(1);
	if (!first.startsWith("-") || !pluginModes.has(mode)) {
		r2log(R2JADX_HELP);
		return;
	}
	if (mode === "s" && !arg) {
		r2log("Usage: r2jadx -s text");
		return;
	}
	try {
		const { file, context } = currentDex();
		if (mode === "C") {
			r2jadxClearCache(file);
		} else if (mode === "s") {
			printOutput(r2jadxSearch(r2jadxSearchClasses(file), arg, context.base), true);
		} else {
			const output = r2jadxDecompile(file, mode, context);
			if (mode === "dc*") {
				output.split("\n").filter(Boolean).forEach(r2cmd);
			} else {
				printOutput(output, [ "a", "ahl", "all", "cat", "dc", "hl", "ll" ].includes(mode));
			}
		}
	} catch (error) {
		r2error(error instanceof Error ? error.message : String(error));
	}
}

export function r2jadxBegin(): void {
	r2unload("core", "r2jadx");
	r2plugin("core", function() {
		function coreCall(cmd: string): boolean {
			const alias = r2jadxConfig.alias && cmd.startsWith("j-");
			if (alias) {
				r2jadxMain(cmd.slice(1).trim());
				return true;
			}
			const match = /^(pd:j|r2jadx)([^\s]*)(?:\s+(.*))?$/.exec(cmd.trim());
			if (!match) {
				return false;
			}
			const [, command, suffix, arg = "" ] = match;
			if (command === "pd:j") {
				r2jadxPd(suffix, arg);
			} else if (suffix === "?") {
				r2log(R2JADX_HELP + "\n\n" + R2JADX_PDC_HELP);
			} else if (suffix.startsWith("-") || (!suffix && arg)) {
				r2jadxMain((suffix + " " + arg).trim());
			} else if (!suffix && r2cmd("e cmd.pdc").trim() !== "r2jadx") {
				r2log(R2JADX_HELP);
			} else if (pdcModes.has(suffix) || suffix.endsWith("?")) {
				r2jadxPd(suffix, arg);
			} else {
				return false;
			}
			return true;
		}
		return {
			name: "r2jadx",
			license: "MIT",
			desc: "jadx decompiler for radare2",
			call: coreCall
		};
	});
}
