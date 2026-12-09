import type { JadxClass, JadxMethod, R2JadxContext } from "./types";
import { r2jadxConfig } from "./config";
import { r2cmd, r2error, r2syscmd } from "./r2api";
import { r2jadxCommentCommands, r2jadxMethodLines, r2jadxText } from "./method";
import {
	dex2path,
	parseOffset,
	pathJoin,
	readFile,
	runCmd,
	shellQuote,
	toPaddedHexString,
	walkSync,
	writeFile,
} from "./util";
import {
	r2jadxDisplayAddressLine,
	r2jadxDisplayLine,
} from "./format";

interface R2JadxXrefRecord {
	kind: "class" | "method";
	target: string;
	addr: number;
	scope: string;
	line: string;
}

interface R2JadxXrefSymbol {
	kind: "class" | "method";
	target: string;
	min: number;
	max: number;
}

interface R2JadxXrefIndex {
	version: number;
	symbols: R2JadxXrefSymbol[];
	records: R2JadxXrefRecord[];
}

interface R2JadxMapping {
	classes: Array<{
		json?: string;
		alias?: string;
		methods?: Array<{ offset?: string | number }>;
	}>;
}

interface R2JadxMethodLocation {
	header: number;
	file: string;
	className?: string;
}

interface R2JadxMethodIndex {
	methods: R2JadxMethodLocation[];
	files: string[];
}

interface R2JadxMethodRange {
	start: number;
	end: number;
}

interface R2JadxMethodMatch extends R2JadxMethodRange {
	method: JadxMethod;
}

interface R2JadxClassFile {
	classes: JadxClass[];
	methods: Map<number, JadxMethod>;
}

const DEX_CODE_HEADER_SIZE = 16;
const methodIndexes = new Map<string, R2JadxMethodIndex>();
const classFiles = new Map<string, R2JadxClassFile>();
const r2jadxImportCache = new WeakMap<JadxClass, string[]>();

function cacheEntry<T>(cache: Map<string, T>, key: string, value: T, limit: number): T {
	cache.delete(key);
	cache.set(key, value);
	if (cache.size > limit) {
		const oldest = cache.keys().next();
		if (!oldest.done) {
			cache.delete(oldest.value);
		}
	}
	return value;
}

function r2jadxClassOffset(data: JadxClass): number {
	const offsets = (data.methods || []).map(r2jadxMethodStart).filter((offset) => Number.isFinite(offset));
	return offsets.length > 0 ? Math.min(...offsets) : 0;
}

function r2jadxQualifiedClassName(data: JadxClass): string {
	const className = data.name || "";
	const packageName = data.package || "";
	if (packageName.length > 0 && className.indexOf(packageName + ".") === 0) {
		return className;
	}
	return packageName.length > 0 && className.length > 0 ? packageName + "." + className : className;
}

function r2jadxRecord(addr: number, fields: Record<string, string | number>): string {
	let res = toPaddedHexString(addr, 8);
	for (const key of Object.keys(fields)) {
		res += "\t" + key + "\t" + String(fields[key]);
	}
	return res + "\n";
}

function r2jadxImportPackage(importName: string): string {
	const trimmed = importName.replace(/\.\*$/, "");
	const lastDot = trimmed.lastIndexOf(".");
	return lastDot === -1 ? "" : trimmed.slice(0, lastDot);
}

function r2jadxClassImports(data: JadxClass): string[] {
	const cached = r2jadxImportCache.get(data);
	if (cached) {
		return cached;
	}
	let imports = data.imports?.slice() || [];
	if (!data.imports && data.source) {
		try {
			const source = readFile(data.source.replace(/\.json$/, ".java"));
			imports = Array.from(source.matchAll(/^\s*import\s+(?:static\s+)?([^;]+);$/gm), (match) => match[1]);
		} catch {
			return [];
		}
	}
	const result = Array.from(new Set(imports)).sort();
	r2jadxImportCache.set(data, result);
	return result;
}

function r2jadxPackageLine(data: JadxClass): string {
	return toPaddedHexString(r2jadxClassOffset(data), 8) + "\t" + (data.package || "") + "\t" + r2jadxQualifiedClassName(data) + "\n";
}

function r2jadxImportLines(data: JadxClass, brief: boolean): string {
	let res = "";
	for (const importName of r2jadxClassImports(data)) {
		if (brief) {
			res += toPaddedHexString(r2jadxClassOffset(data), 8) + "\t" + importName + "\n";
			continue;
		}
		res += r2jadxRecord(r2jadxClassOffset(data), {
			"kind": "import",
			"package": data.package || "",
			"class": r2jadxQualifiedClassName(data),
			"import": importName,
			"import_package": r2jadxImportPackage(importName),
		});
	}
	return res;
}

function r2jadxCompactLine(line: string): string {
	return line.trim().replace(/\s+/g, " ");
}

function r2jadxXrefScope(data: JadxClass, method: JadxMethod): string {
	return r2jadxQualifiedClassName(data) + "." + method.name;
}

function r2jadxShortClassName(data: JadxClass): string {
	const name = data.name || "";
	return name.split(".").pop() || name;
}

function r2jadxMethodKey(data: JadxClass, method: JadxMethod): string {
	return r2jadxQualifiedClassName(data) + "." + method.name;
}

function r2jadxClassMaps(classes: JadxClass[]): {
	byQualified: Record<string, JadxClass>,
	byShort: Record<string, JadxClass[]>,
} {
	const byQualified: Record<string, JadxClass> = {};
	const byShort: Record<string, JadxClass[]> = {};
	for (const data of classes) {
		const qualifiedName = r2jadxQualifiedClassName(data);
		const shortName = r2jadxShortClassName(data);
		if (qualifiedName.length > 0) {
			byQualified[qualifiedName] = data;
		}
		if (shortName.length > 0) {
			byShort[shortName] = byShort[shortName] || [];
			byShort[shortName].push(data);
		}
	}
	return { byQualified, byShort };
}

function r2jadxResolveClassName(name: string, source: JadxClass, byQualified: Record<string, JadxClass>, byShort: Record<string, JadxClass[]>): JadxClass | undefined {
	if (byQualified[name]) {
		return byQualified[name];
	}
	for (const importName of r2jadxClassImports(source)) {
		if (importName === name || importName.endsWith("." + name)) {
			return byQualified[importName];
		}
		if (importName.endsWith(".*") && byQualified[importName.slice(0, -1) + name]) {
			return byQualified[importName.slice(0, -1) + name];
		}
	}
	const packageName = source.package || "";
	if (packageName.length > 0 && byQualified[packageName + "." + name]) {
		return byQualified[packageName + "." + name];
	}
	const matches = byShort[name] || [];
	return matches.length === 1 ? matches[0] : undefined;
}

function r2jadxHasMethod(data: JadxClass, methodName: string): boolean {
	return (data.methods || []).some((method) => method.name === methodName);
}

function r2jadxAddXref(records: R2JadxXrefRecord[], seen: Set<string>, record: R2JadxXrefRecord): void {
	const key = record.kind + "\t" + record.target + "\t" + record.addr + "\t" + record.scope + "\t" + record.line;
	if (!seen.has(key)) {
		seen.add(key);
		records.push(record);
	}
}

function r2jadxIndexClassRef(records: R2JadxXrefRecord[], seen: Set<string>, source: JadxClass, target: JadxClass, addr: number, scope: string, line: string): void {
	if (source === target) {
		return;
	}
	r2jadxAddXref(records, seen, {
		kind: "class",
		target: r2jadxQualifiedClassName(target),
		addr,
		scope,
		line,
	});
}

function r2jadxIndexMethodRef(records: R2JadxXrefRecord[], seen: Set<string>, target: JadxClass, methodName: string, addr: number, scope: string, line: string): void {
	if (!r2jadxHasMethod(target, methodName)) {
		return;
	}
	r2jadxAddXref(records, seen, {
		kind: "method",
		target: r2jadxQualifiedClassName(target) + "." + methodName,
		addr,
		scope,
		line,
	});
}

function r2jadxIndexXrefLine(records: R2JadxXrefRecord[], seen: Set<string>, source: JadxClass, method: JadxMethod, line: string, addr: number, byQualified: Record<string, JadxClass>, byShort: Record<string, JadxClass[]>): void {
	const compactLine = r2jadxCompactLine(line);
	if (compactLine.length === 0) {
		return;
	}
	const scope = r2jadxXrefScope(source, method);
	const qualifiedClassRe = /\b(?:[a-z_$][A-Za-z0-9_$]*\.)+[A-Z_$][A-Za-z0-9_$]*\b/g;
	const shortClassRe = /\b[A-Z_$][A-Za-z0-9_$]*\b/g;
	const callRe = /\b((?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
	const bareCallRe = /(^|[^A-Za-z0-9_$\.])([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
	let match: RegExpExecArray | null;
	while ((match = qualifiedClassRe.exec(compactLine))) {
		const target = r2jadxResolveClassName(match[0], source, byQualified, byShort);
		if (target) {
			r2jadxIndexClassRef(records, seen, source, target, addr, scope, compactLine);
		}
	}
	while ((match = shortClassRe.exec(compactLine))) {
		const target = r2jadxResolveClassName(match[0], source, byQualified, byShort);
		if (target) {
			r2jadxIndexClassRef(records, seen, source, target, addr, scope, compactLine);
		}
	}
	while ((match = callRe.exec(compactLine))) {
		const target = r2jadxResolveClassName(match[1], source, byQualified, byShort);
		if (target) {
			r2jadxIndexClassRef(records, seen, source, target, addr, scope, compactLine);
			r2jadxIndexMethodRef(records, seen, target, match[2], addr, scope, compactLine);
		}
	}
	while ((match = bareCallRe.exec(compactLine))) {
		r2jadxIndexMethodRef(records, seen, source, match[2], addr, scope, compactLine);
	}
}

function r2jadxBuildXrefSymbols(classes: JadxClass[]): R2JadxXrefSymbol[] {
	const symbols: R2JadxXrefSymbol[] = [];
	for (const data of classes) {
		const classOffsets: number[] = [];
		for (const method of data.methods || []) {
			const range = r2jadxMethodRange(method);
			if (!isNaN(range.min) && !isNaN(range.max)) {
				classOffsets.push(range.min, range.max);
			}
		}
		if (classOffsets.length > 0) {
			symbols.push({
				kind: "class",
				target: r2jadxQualifiedClassName(data),
				min: Math.min(...classOffsets),
				max: Math.max(...classOffsets),
			});
		}
		for (const method of data.methods || []) {
			const range = r2jadxMethodRange(method);
			if (!isNaN(range.min) && !isNaN(range.max)) {
				symbols.push({
					kind: "method",
					target: r2jadxMethodKey(data, method),
					min: range.min,
					max: range.max,
				});
			}
		}
	}
	return symbols;
}

function r2jadxBuildXrefIndex(classes: JadxClass[]): R2JadxXrefIndex {
	const records: R2JadxXrefRecord[] = [];
	const seen = new Set<string>();
	const maps = r2jadxClassMaps(classes);
	for (const source of classes) {
		const scope = r2jadxQualifiedClassName(source);
		for (const importName of r2jadxClassImports(source)) {
			const target = maps.byQualified[importName];
			if (target) {
				r2jadxIndexClassRef(records, seen, source, target, r2jadxClassOffset(source), scope, "import " + importName);
			}
		}
		for (const method of source.methods || []) {
			let lastOffset = r2jadxMethodStart(method);
			if (!Number.isFinite(lastOffset)) {
				continue;
			}
			for (const line of method.lines || []) {
				if (line.offset) {
					lastOffset = parseOffset(line.offset);
				}
				r2jadxIndexXrefLine(records, seen, source, method, line.code || "", lastOffset, maps.byQualified, maps.byShort);
			}
		}
	}
	return {
		version: 2,
		symbols: r2jadxBuildXrefSymbols(classes),
		records: records.sort((a, b) => a.target === b.target ? a.addr - b.addr : a.target.localeCompare(b.target)),
	};
}

function r2jadxXrefIndexPath(target: string): string {
	return pathJoin(target, "r2jadx-xrefs.json");
}

function r2jadxReadXrefIndex(indexFile: string): R2JadxXrefIndex | undefined {
	try {
		const parsed = JSON.parse(readFile(indexFile)) as R2JadxXrefIndex;
		return parsed.version === 2 && Array.isArray(parsed.symbols) && Array.isArray(parsed.records) ? parsed : undefined;
	} catch {
		return undefined;
	}
}

function r2jadxLoadXrefIndex(target: string, classes: JadxClass[]): R2JadxXrefIndex {
	const indexFile = r2jadxXrefIndexPath(target);
	const cached = r2jadxReadXrefIndex(indexFile);
	if (cached) {
		return cached;
	}
	const records = r2jadxBuildXrefIndex(classes);
	writeFile(indexFile, JSON.stringify(records));
	return records;
}

function r2jadxXrefSymbol(index: R2JadxXrefIndex, context: R2JadxContext): R2JadxXrefSymbol | undefined {
	const methods = index.symbols.filter((symbol) => symbol.kind === "method" && context.offset >= symbol.min && context.offset <= symbol.max);
	if (methods.length > 0) {
		return methods[0];
	}
	return index.symbols.find((symbol) => symbol.kind === "class" && context.offset >= symbol.min && context.offset <= symbol.max);
}

function r2jadxXrefLinesFromIndex(index: R2JadxXrefIndex, context: R2JadxContext): string {
	const target = r2jadxXrefSymbol(index, context);
	if (!target) {
		return "";
	}
	let res = "";
	for (const record of index.records) {
		if (record.kind === target.kind && record.target === target.target) {
			res += toPaddedHexString(record.addr + context.base, 8) + "\t" + record.scope + "\t" + record.line + "\n";
		}
	}
	return res;
}

function r2jadxXrefLines(target: string, classes: JadxClass[], context: R2JadxContext): string {
	return r2jadxXrefLinesFromIndex(r2jadxLoadXrefIndex(target, classes), context);
}

function readMethodIndex(target: string): R2JadxMethodIndex {
	const cached = methodIndexes.get(target);
	if (cached) {
		return cacheEntry(methodIndexes, target, cached, 4);
	}
	const sources = pathJoin(target, "sources");
	const mapping = JSON.parse(readFile(pathJoin(sources, "mapping.json"))) as R2JadxMapping;
	const methods: R2JadxMethodLocation[] = [];
	const files = new Set<string>();
	for (const klass of mapping.classes) {
		if (!klass.json) {
			continue;
		}
		const file = pathJoin(sources, klass.json);
		files.add(file);
		for (const method of klass.methods || []) {
			const header = parseOffset(method.offset);
			if (header >= 0x70) {
				methods.push({ header, file, className: klass.alias });
			}
		}
	}
	methods.sort((a, b) => a.header - b.header);
	return cacheEntry(methodIndexes, target, { methods, files: Array.from(files) }, 4);
}

function methodIndexAt(methods: R2JadxMethodLocation[], offset: number): number {
	let lo = 0;
	let hi = methods.length;
	while (lo < hi) {
		const mid = Math.floor((lo + hi) / 2);
		if (methods[mid].header + DEX_CODE_HEADER_SIZE <= offset) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo - 1;
}

function readClassFile(fileName: string): R2JadxClassFile {
	const cached = classFiles.get(fileName);
	if (cached) {
		return cacheEntry(classFiles, fileName, cached, 64);
	}
	const root = JSON.parse(readFile(fileName)) as JadxClass;
	const classes: JadxClass[] = [];
	const methods = new Map<number, JadxMethod>();
	function add(klass: JadxClass): void {
		klass.source = fileName;
		classes.push(klass);
		for (const method of klass.methods || []) {
			methods.set(parseOffset(method.offset), method);
		}
		for (const inner of klass["inner-classes"] || []) {
			add(inner);
		}
	}
	add(root);
	return cacheEntry(classFiles, fileName, { classes, methods }, 64);
}

export function r2jadxMethodStart(method: JadxMethod): number {
	const header = parseOffset(method.offset);
	return header >= 0x70 ? header + DEX_CODE_HEADER_SIZE : NaN;
}

function readMethodRange(location: R2JadxMethodLocation, context: R2JadxContext): R2JadxMethodRange | undefined {
	const start = location.header + DEX_CODE_HEADER_SIZE;
	if (start >= context.size) {
		return undefined;
	}
	// The DEX code_item stores its instruction count in 16-bit code units.
	const bytes = r2cmd("p8 4 @ " + toPaddedHexString(context.base + start - 4, 8)).trim();
	if (!/^[\da-f]{8}$/i.test(bytes)) {
		return undefined;
	}
	const length = parseInt(bytes.match(/../g)!.reverse().join(""), 16) * 2;
	const end = start + length;
	if (length === 0 || end > context.size) {
		return undefined;
	}
	return { start, end };
}

function findLocation(target: string, context: R2JadxContext): R2JadxMethodLocation | undefined {
	const { methods } = readMethodIndex(target);
	return methods[methodIndexAt(methods, context.offset)];
}

function findLocatedMethod(target: string, context: R2JadxContext) {
	const location = findLocation(target, context);
	if (location) {
		const range = readMethodRange(location, context);
		if (range && context.offset < range.end) {
			return { location, range };
		}
	}
	return undefined;
}

function findClass(target: string, context: R2JadxContext): JadxClass | undefined {
	const match = findLocatedMethod(target, context);
	if (match) {
		const { location } = match;
		const { classes } = readClassFile(location.file);
		return classes.find((klass) => r2jadxQualifiedClassName(klass) === location.className) || classes[0];
	}
	return undefined;
}

export function r2jadxFindMethod(target: string, context: R2JadxContext, level = "hl"): R2JadxMethodMatch | undefined {
	const match = findLocatedMethod(ensureJson(target, level), context);
	if (!match) {
		return undefined;
	}
	const { location, range } = match;
	let method = readClassFile(location.file).methods.get(location.header);
	if (!method) {
		// Optimized output can omit empty constructors, anonymous classes and inlined methods.
		const fallback = findLocation(ensureJson(target, "fallback"), context);
		if (fallback?.header === location.header) {
			method = readClassFile(fallback.file).methods.get(fallback.header);
		}
	}
	return method && { method, ...range };
}

export function* r2jadxLinearMethods(target: string, context: R2JadxContext): Iterable<R2JadxMethodMatch> {
	const { methods } = readMethodIndex(ensureJson(target, "hl"));
	for (let i = Math.max(0, methodIndexAt(methods, context.offset)); i < methods.length; i++) {
		const location = methods[i];
		const range = readMethodRange(location, context);
		if (range && range.end > context.offset) {
			const method = readClassFile(location.file).methods.get(location.header);
			if (method) {
				yield { method, ...range };
			}
		}
	}
}

function r2jadxMethodRange(method: JadxMethod): { min: number, max: number } {
	const min = r2jadxMethodStart(method);
	let max = min;
	for (const line of method.lines || []) {
		const offset = parseOffset(line.offset);
		if (offset > max) {
			max = offset;
		}
	}
	return { min, max: max + 16 };
}

function r2jadxAddressClassSource(classes: JadxClass[], source: string, base: number): string {
	const lines = source.replace(/\r/g, "").split("\n");
	const normalized = lines.map((str) => str.trim().replace(/\s+/g, " "));
	const declarations = new Map<string, number[]>();
	for (let i = 0; i < normalized.length; i++) {
		const line = normalized[i];
		if (line.endsWith(" {")) {
			const key = line.slice(0, -2);
			const positions = declarations.get(key) || [];
			positions.push(i);
			declarations.set(key, positions);
		}
	}
	const addresses = new Map<number, number>();
	for (const klass of classes) {
		for (const method of klass.methods || []) {
			const start = r2jadxMethodStart(method);
			const signature = method.declaration?.trim().split(/\r?\n/).pop()?.trim().replace(/\s+/g, " ");
			const row = signature ? declarations.get(signature)?.shift() : undefined;
			if (row === undefined || !Number.isFinite(start)) {
				continue;
			}
			addresses.set(row, start + base);
			const indent = lines[row].match(/^\s*/)?.[0] || "";
			let end = row + 1;
			while (end < lines.length && lines[end] !== indent + "}") {
				end++;
			}
			let next = row + 1;
			for (const line of method.lines || []) {
				const code = line.code.trim().replace(/\s+/g, " ");
				if (!code) {
					continue;
				}
				for (let i = next; i < end; i++) {
					if (normalized[i] === code) {
						const offset = parseOffset(line.offset);
						if (offset >= start) {
							addresses.set(i, offset + base);
						}
						next = i + 1;
						break;
					}
				}
			}
		}
	}
	return r2jadxText(lines.map((str, index) => ({ str, offset: addresses.get(index) })), true);
}

function* readClasses(target: string): Iterable<JadxClass> {
	for (const file of readMethodIndex(target).files) {
		try {
			yield* readClassFile(file).classes;
		} catch (error) {
			r2error(file + ": " + error);
		}
	}
}

function r2jadxCrawlFiles(target: string, mode: string, context: R2JadxContext): string {
	if (mode === "x") {
		const cached = r2jadxReadXrefIndex(r2jadxXrefIndexPath(target));
		if (cached) {
			return r2jadxXrefLinesFromIndex(cached, context);
		}
	}
	let res = "";
	if (mode === "pl") {
		const packages: Record<string, { addr: number, count: number }> = {};
		for (const data of readClasses(target)) {
			const packageName = data.package || "";
			const addr = r2jadxClassOffset(data);
			const entry = packages[packageName] || { addr, count: 0 };
			entry.addr = Math.min(entry.addr, addr);
			entry.count++;
			packages[packageName] = entry;
		}
		for (const packageName of Object.keys(packages).sort()) {
			res += r2jadxRecord(packages[packageName].addr, { "kind": "package", "package": packageName, "classes": packages[packageName].count });
		}
		return res;
	}
	if (mode === "pi") {
		const current = findClass(target, context);
		const packageName = current?.package || "";
		const packageImports: Record<string, { addr: number, count: number }> = {};
		for (const data of readClasses(target)) {
			if ((data.package || "") !== packageName) {
				continue;
			}
			for (const importName of r2jadxClassImports(data)) {
				const entry = packageImports[importName] || { addr: r2jadxClassOffset(data), count: 0 };
				entry.addr = Math.min(entry.addr, r2jadxClassOffset(data));
				entry.count++;
				packageImports[importName] = entry;
			}
		}
		for (const importName of Object.keys(packageImports).sort()) {
			res += r2jadxRecord(packageImports[importName].addr, {
				"kind": "package_import",
				"package": packageName,
				"import": importName,
				"import_package": r2jadxImportPackage(importName),
				"classes": packageImports[importName].count,
			});
		}
		return res;
	}
	if (mode === "x") {
		return r2jadxXrefLines(target, Array.from(readClasses(target)), context);
	}
	for (const data of readClasses(target)) {
		if (mode === "i") {
			res += r2jadxImportLines(data, false);
		} else {
			for (const method of data.methods || []) {
				res += "\n" + r2jadxDisplayAddressLine(r2jadxMethodStart(method) + context.base, method.name + ":") + "\n";
				let offset = r2jadxMethodStart(method);
				for (const line of method.lines || []) {
					const address = parseOffset(line.offset);
					if (Number.isFinite(address)) {
						offset = address;
					}
					res += r2jadxDisplayAddressLine(offset + context.base, r2jadxDisplayLine(line.code)) + "\n";
				}
			}
		}
	}
	return res;
}

function runJadx(target: string, outdir: string, format: string, options: string[]): string {
	return runCmd([ "r2pm", "-r", "jadx", "--output-format", format, "-d", outdir, ...options, target ]);
}

function ensureJson(target: string, level: string): string {
	const outdir = pathJoin(dex2path(target), level);
	try {
		readMethodIndex(outdir);
	} catch {
		const options = [ "--show-bad-code" ];
		if (level === "ll") {
			options.push("-m", "simple");
		} else if (level === "fallback") {
			options.push("-m", "fallback", "--no-inline-anonymous", "--no-inline-methods");
		}
		const output = runJadx(target, outdir, "json", options);
		try {
			readMethodIndex(outdir);
		} catch {
			throw new Error(output.trim() || "JADX did not produce JSON in " + outdir);
		}
	}
	return outdir;
}

function readJavaSources(target: string): string {
	const outdir = pathJoin(dex2path(target), "hl");
	const dir = pathJoin(outdir, "sources");
	let files = walkSync(dir, "*.java");
	if (!files.length) {
		const output = runJadx(target, outdir, "java", [ "--show-bad-code" ]);
		files = walkSync(dir, "*.java");
		if (!files.length) {
			throw new Error(output.trim() || "JADX did not produce Java sources in " + outdir);
		}
	}
	return files.sort().map(readFile).join("\n");
}

function readClassSource(target: string, json: string): string {
	const file = json.replace(/\.json$/, ".java");
	try {
		return readFile(file);
	} catch {
		const output = runJadx(target, pathJoin(dex2path(target), "hl"), "java", [ "--show-bad-code" ]);
		try {
			return readFile(file);
		} catch {
			throw new Error(output.trim() || "JADX did not produce " + file);
		}
	}
}

export function r2jadxClearCache(target: string): void {
	const outdir = dex2path(target);
	if (r2syscmd("rm -rf -- " + shellQuote(outdir)) !== 0) {
		throw new Error("Cannot clear cache " + outdir);
	}
	for (const path of methodIndexes.keys()) {
		if (path.startsWith(outdir + "/")) {
			methodIndexes.delete(path);
		}
	}
	for (const path of classFiles.keys()) {
		if (path.startsWith(outdir + "/")) {
			classFiles.delete(path);
		}
	}
}

export function r2jadxSearchClasses(target: string): Iterable<JadxClass> {
	return readClasses(ensureJson(target, "hl"));
}

export function r2jadxDecompile(target: string, mode: string, context: R2JadxContext): string {
	switch (mode) {
	case "a":
	case "cat":
		return readJavaSources(target);
	case "all":
		return r2jadxCrawlFiles(ensureJson(target, "ll"), mode, context);
	case "ahl":
	case "i":
	case "pi":
	case "pl":
	case "x":
		return r2jadxCrawlFiles(ensureJson(target, "hl"), mode, context);
	}

	const error = "No JADX method at " + toPaddedHexString(context.offset + context.base, 8);
	if (mode === "hl" || mode === "ll") {
		const match = r2jadxFindMethod(target, context, mode);
		if (!match) {
			throw new Error(error);
		}
		return r2jadxText(r2jadxMethodLines(match.method, match.start, context.base, match.end), r2jadxConfig.addr);
	}
	const klass = findClass(ensureJson(target, "hl"), context);
	if (!klass) {
		throw new Error(error);
	}
	switch (mode) {
	case "ci":
		return r2jadxImportLines(klass, true);
	case "cn":
		return r2jadxQualifiedClassName(klass);
	case "p":
		return r2jadxPackageLine(klass);
	case "dc":
		if (klass.source) {
			const source = readClassSource(target, klass.source);
			return r2jadxConfig.addr ?
				r2jadxAddressClassSource(readClassFile(klass.source).classes, source, context.base) : source;
		}
		return "";
	case "dc*":
		return (klass.methods || []).flatMap((method) => r2jadxCommentCommands(
			r2jadxMethodLines(method, r2jadxMethodStart(method), context.base))).join("\n");
	}
	return "";
}
