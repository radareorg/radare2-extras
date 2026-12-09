export type Offset = string | number | undefined;

export interface JadxLine {
	offset?: Offset;
	code: string;
}

export interface JadxMethod {
	offset: Offset;
	name: string;
	declaration?: string;
	lines?: JadxLine[];
}

export interface JadxField {
	name: string;
	declaration?: string;
}

export interface JadxClass {
	name?: string;
	package?: string;
	declaration?: string;
	fields?: JadxField[];
	imports?: string[];
	source?: string;
	methods?: JadxMethod[];
	"inner-classes"?: JadxClass[];
}

export interface R2Info {
	core?: {
		file: string;
		format?: string;
		size: number;
	};
	bin?: { baddr: number };
}

export interface R2JadxContext {
	offset: number;
	base: number;
	size: number;
}

export interface R2JadxCodeLine {
	str: string;
	offset?: number;
	declaration?: true;
}
