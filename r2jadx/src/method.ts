import { r2jadxDisplayLine, r2jadxIndentLine } from "./format";
import { b64encode, r2cmdj } from "./r2api";
import type { JadxMethod, R2JadxCodeLine } from "./types";
import { parseOffset, toPaddedHexString } from "./util";

export function r2jadxMethodLines(method: JadxMethod, start: number, base: number, end = Infinity, bodyOnly = false): R2JadxCodeLine[] {
	const declaration = (method.declaration || method.name).trim().split(/\r?\n/);
	const offset = Number.isFinite(start) ? start + base : undefined;
	const lines = bodyOnly ? [] : declaration.map((str, index): R2JadxCodeLine => ({
		str: str + (index === declaration.length - 1 ? " {" : ""),
		offset,
		declaration: true,
	}));
	for (const { code, offset } of method.lines || []) {
		if (!code) {
			continue;
		}
		const addr = parseOffset(offset);
		lines.push({
			str: r2jadxIndentLine(code, 1),
			offset: addr >= start && addr < end ? addr + base : undefined,
		});
	}
	if (!bodyOnly) {
		lines.push({ str: "}" });
	}
	return lines;
}

function utf8Length(str: string): number {
	let bytes = 0;
	for (const char of str) {
		const point = char.codePointAt(0)!;
		bytes += point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
	}
	return bytes;
}

export function r2jadxJson(lines: R2JadxCodeLine[], error?: string): string {
	let end = 0;
	const annotations = [];
	for (const { str, offset, declaration } of lines) {
		const start = end;
		end += utf8Length(str) + 1;
		if (offset !== undefined && !declaration) {
			annotations.push({ start, end, type: "offset", offset });
		}
	}
	const code = lines.map(({ str }) => str + "\n").join("");
	const result = { code, annotations, lines: lines.map(({ str, offset }) => ({ str, offset })) };
	return JSON.stringify(error ? { ...result, errors: [ error ] } : result);
}

function addressColumn(offset: number | undefined, width: number): string {
	return offset === undefined ? " ".repeat(width) : toPaddedHexString(offset, width - 2);
}

export function r2jadxText(lines: R2JadxCodeLine[], addresses: boolean): string {
	if (!addresses) {
		return lines.map(({ str }) => str).join("\n");
	}
	const max = lines.reduce((addr, line) => Math.max(addr, line.offset ?? 0), 0);
	const width = toPaddedHexString(max, 8).length;
	return lines.map(({ str, offset }) => addressColumn(offset, width) + " | " + str).join("\n");
}

interface R2DisassemblyOp {
	addr?: number;
	offset?: number;
	opcode?: string;
	disasm?: string;
}

export function r2jadxDisassembly(lines: R2JadxCodeLine[], start: number, end: number): string {
	const ops = r2cmdj<R2DisassemblyOp[]>("pDj " + (end - start) + " @ " + toPaddedHexString(start, 8));
	const instructions = (ops || []).map((op) => ({
		offset: op.addr ?? op.offset ?? -1,
		asm: (op.disasm || op.opcode || "").replace(/\s+/g, " ").trim(),
	})).filter(({ offset }) => offset >= start && offset < end);
	const width = instructions.reduce((max, op) => Math.max(max, op.asm.length), 0);
	const addressWidth = toPaddedHexString(end - 1, 8).length;
	const rows: string[] = [];
	const row = (str: string, offset?: number, asm = "") =>
		rows.push(addressColumn(offset, addressWidth) + " | " + asm.padEnd(width) + " | " + str);

	// Assign each instruction to the next mapped source statement in address order.
	// Render those groups in JADX's source order, which can differ from bytecode order.
	const lineAt = new Map<number, number>();
	for (const [index, { offset }] of lines.entries()) {
		if (offset !== undefined) {
			lineAt.set(offset, index);
		}
	}
	const anchors = Array.from(lineAt.keys()).sort((a, b) => a - b);
	const groups = new Map<number, typeof instructions>();
	let next = 0;
	for (const instruction of instructions) {
		while (next < anchors.length && anchors[next] < instruction.offset) {
			next++;
		}
		const anchor = anchors[next] ?? end;
		const group = groups.get(anchor) || [];
		group.push(instruction);
		groups.set(anchor, group);
	}
	for (const [index, { offset, str }] of lines.slice(0, -1).entries()) {
		const group = offset !== undefined && lineAt.get(offset) === index ? groups.get(offset) : undefined;
		for (const instruction of group || []) {
			if (instruction.offset !== offset) {
				row("", instruction.offset, instruction.asm);
			}
		}
		row(str, offset, group?.find((instruction) => instruction.offset === offset)?.asm);
	}
	for (const instruction of groups.get(end) || []) {
		row("", instruction.offset, instruction.asm);
	}
	row(lines[lines.length - 1].str);
	return rows.join("\n");
}

export function r2jadxCommentCommands(lines: R2JadxCodeLine[]): string[] {
	const comments = new Map<number, string[]>();
	for (const { str, offset } of lines) {
		if (offset === undefined) {
			continue;
		}
		const text = r2jadxDisplayLine(str).trim();
		if (text && !/^[{}]+$/.test(text)) {
			const group = comments.get(offset) || [];
			group.push(text);
			comments.set(offset, group);
		}
	}
	return Array.from(comments, ([offset, group]) =>
		"CCu base64:" + b64encode(group.join("\n")) + " @ " + toPaddedHexString(offset, 8));
}
