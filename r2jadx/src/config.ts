import { r2error, r2log } from "./r2api";

export interface R2JadxConfig {
	alias: boolean;
	addr: boolean;
	color: boolean;
	indent: boolean;
}

interface R2JadxConfigHandler {
	get: () => string;
	set: (value: string) => boolean;
}

export const r2jadxConfig: R2JadxConfig = {
	alias: true,
	addr: false,
	color: true,
	indent: true,
};

export const R2JADX_HELP = `Usage: r2jadx [-mode]
Setup: e cmd.pdc=pd:j  (pd:j? lists the pdc commands)
Alias: j-<mode>
 -C   = clear jadx cache directory for the current DEX
 -a   = show decompilation of all the classes
 -ahl = all high level decompilation
 -all = all low level decompilation
 -cat = alias for -a
 -ci  = list current class imports
 -cn  = show current classname
 -d   = decompile current function
 -d*  = import current function decompilation as comments
 -da  = show current function with Dalvik disassembly
 -dc  = decompile current class
 -dc* = import current class decompilation as comments
 -dj  = decompile current function as annotated JSON
 -do  = show current function with instruction addresses
 -e   = display or change plugin config
 -hl  = show high-level decompilation of current function
 -i   = list all imports
 -ll  = show low-level decompilation of current function
 -p   = show current package
 -pi  = list current package imports
 -pl  = list all packages
 -s   = search decompiled code for text
 -x   = show xrefs to current function or class`;

export const R2JADX_PDC_HELP = `Usage: pd:j[abcjlot*?]
Setup: e cmd.pdc=pd:j
 pd:j         decompile the current DEX method
 pd:j*        emit CCu commands for the current method
 pd:j=        alias for pd:ja
 pd:ja        show addresses and Dalvik disassembly beside Java
 pd:jb        show mapped Java statements for the current analyzed block
 pd:jc        show Java source for the current class
 pd:jj        emit annotated JSON and iaito-compatible lines
 pd:jjb       emit annotated JSON for the method body, for block consumers
 pd:jl [rows] show addressed Java from the current seek across methods
 pd:jo        show Java with instruction addresses
 pd:jt        dump JADX's method JSON for debugging`;

function parseBoolean(value: string): boolean | undefined {
	switch (value.toLowerCase()) {
	case "1":
	case "true":
	case "yes":
	case "on":
		return true;
	case "0":
	case "false":
	case "no":
	case "off":
		return false;
	}
	return undefined;
}

function boolConfigHandler(key: keyof R2JadxConfig): R2JadxConfigHandler {
	return {
		get: () => String(r2jadxConfig[key]),
		set: (value: string): boolean => {
			const parsed = parseBoolean(value);
			if (parsed === undefined) {
				r2error("Invalid boolean value: " + value);
				return false;
			}
			r2jadxConfig[key] = parsed;
			return true;
		}
	};
}

const r2jadxConfigHandlers: Record<string, R2JadxConfigHandler> = {
	"addr": boolConfigHandler("addr"),
	"alias": boolConfigHandler("alias"),
	"color": boolConfigHandler("color"),
	"indent": boolConfigHandler("indent"),
};

export function r2jadxIsHelpArg(arg: string): boolean {
	switch (arg) {
	case "":
	case "?":
	case "h":
	case "help":
	case "-h":
	case "-help":
	case "--help":
		return true;
	}
	return false;
}

export function r2jadxListConfig(): void {
	for (const key of Object.keys(r2jadxConfigHandlers)) {
		r2log("r2jadx -e " + key + "=" + r2jadxConfigHandlers[key].get());
	}
}

export function r2jadxEvalConfig(arg: string): void {
	const eqIndex = arg.indexOf("=");
	const key = (eqIndex === -1 ? arg : arg.slice(0, eqIndex)).trim();
	const value = eqIndex === -1 ? undefined : arg.slice(eqIndex + 1).trim();
	const handler = r2jadxConfigHandlers[key];
	if (!Object.prototype.hasOwnProperty.call(r2jadxConfigHandlers, key)) {
		r2error("Unknown config key: " + key);
		return;
	}
	if (value === "?") {
		r2log("true\nfalse");
		return;
	}
	if (value === undefined) {
		r2log(handler.get());
		return;
	}
	handler.set(value);
}
