import type { JadxClass, Offset } from "./types";
import { r2jadxDisplayLine } from "./format";
import { r2jadxMethodStart } from "./jadx";
import { parseOffset, toPaddedHexString } from "./util";

function r2jadxQualifiedClassName(data: JadxClass): string {
	const className = data.name || "";
	const packageName = data.package || "";
	if (packageName.length > 0 && className.indexOf(packageName + ".") === 0) {
		return className;
	}
	return packageName.length > 0 && className.length > 0 ? packageName + "." + className : className;
}

function r2jadxSearchLine(query: string, addr: Offset, scope: string, line: string, base: number): string {
	if (line.indexOf(query) === -1) {
		return "";
	}
	const offset = parseOffset(addr);
	const prefix = isNaN(offset) ? "            " : toPaddedHexString(offset + base, 8) + "  ";
	return prefix + scope + ": " + r2jadxDisplayLine(line).trim() + "\n";
}

function r2jadxSearchClass(data: JadxClass, query: string, base: number): string {
	let res = "";
	const className = r2jadxQualifiedClassName(data);
	if (className.length === 0) {
		return "";
	}
	if (data.declaration) {
		res += r2jadxSearchLine(query, undefined, className, data.declaration, base);
	}
	for (const field of data.fields || []) {
		res += r2jadxSearchLine(query, undefined, className + "." + field.name, field.declaration || field.name, base);
	}
	for (const method of data.methods || []) {
		const methodScope = className + "." + method.name;
		const entry = r2jadxMethodStart(method);
		res += r2jadxSearchLine(query, entry, methodScope, method.declaration || method.name, base);
		let lastOffset: Offset = entry;
		for (const line of method.lines || []) {
			if (line.offset) {
				lastOffset = line.offset;
			}
			res += r2jadxSearchLine(query, lastOffset, methodScope, line.code || "", base);
		}
	}
	return res;
}

export function r2jadxSearch(classes: Iterable<JadxClass>, query: string, base: number): string {
	let res = "";
	for (const data of classes) {
		res += r2jadxSearchClass(data, query, base);
	}
	return res;
}
