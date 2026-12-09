declare function b64(data: string, decode?: boolean): string;

interface R2CorePlugin {
	name: string;
	license: string;
	desc: string;
	call: (cmd: string) => boolean;
}

interface R2Api {
	cmd: (cmd: string) => string;
	cmdj: <T = unknown>(cmd: string) => T;
	error: (msg: string) => boolean;
	fdump: (data: string, file: string) => boolean;
	fload: (file: string) => string;
	log: (msg: string) => boolean;
	plugin: (type: string, factory: () => R2CorePlugin) => void;
	unload: (type: string, name: string) => void;
	syscmd: (cmd: string) => number;
	syscmds: (cmd: string) => string;
}

declare const r2: R2Api;

export function b64encode(data: string): string {
	return b64(data);
}

export function r2cmd(cmd: string): string {
	return r2.cmd(cmd);
}

export function r2log(msg: string): void {
	r2.log(msg);
}

export function r2error(msg: string): void {
	r2.error(msg);
}

export function r2cmdj<T = unknown>(cmd: string): T {
	return r2.cmdj<T>(cmd);
}

export function r2fdump(data: string, file: string): boolean {
	return r2.fdump(data, file);
}

export function r2fload(file: string): string {
	return r2.fload(file);
}

export function r2plugin(type: string, factory: () => R2CorePlugin): void {
	r2.plugin(type, factory);
}

export function r2unload(type: string, name: string): void {
	r2.unload(type, name);
}

export function r2syscmd(cmd: string): number {
	return r2.syscmd(cmd);
}

export function r2syscmds(cmd: string): string {
	return r2.syscmds(cmd);
}
