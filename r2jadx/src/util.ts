import type { Offset } from "./types";
import { r2fdump, r2fload, r2syscmds } from "./r2api";

export function shellQuote(arg: string): string {
	return "'" + arg.replaceAll("'", "'\\''") + "'";
}

export function runCmd(args: string[]): string {
	const cmd = args.map(shellQuote).join(" ");
	return r2syscmds("sh -c " + shellQuote(cmd + " 2>&1 || :"));
}

export function parseOffset(value: Offset): number {
	return parseInt(String(value));
}

export function toPaddedHexString(num: Offset, len: number): string {
	const str = parseOffset(num).toString(16);
	return "0x" + str.padStart(len, "0");
}

export function pathJoin(...args: string[]): string {
	return args.join("/");
}

export function readFile(f: string): string {
	return r2fload(f);
}

export function writeFile(f: string, data: string): void {
	if (!r2fdump(data, f)) {
		throw new Error("Cannot write file: " + f);
	}
}

export function dex2path(target: string): string {
	return target + ".d";
}

export function walkSync(dir: string, pattern: string): string[] {
	const paths = r2syscmds("find " + shellQuote(dir) + " -type f -name " + shellQuote(pattern) + " -print");
	return paths.split("\n").filter(Boolean);
}
