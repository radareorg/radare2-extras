import { r2jadxConfig } from "./config";
import { r2cmd } from "./r2api";
import { toPaddedHexString } from "./util";

export function r2jadxDisplayLine(line: string): string {
	line = line.replaceAll("\t", "  ");
	line = line.replaceAll("\r", "");
	line = line.replaceAll("\n", "");
	return r2jadxConfig.indent ? line : line.trim();
}

export function r2jadxDisplayAddressLine(addr: number | undefined, line: string): string {
	if (!r2jadxConfig.addr) {
		return line;
	}
	const prefix = addr === undefined || !Number.isFinite(addr) ? " ".repeat(12) : toPaddedHexString(addr, 8) + "  ";
	return prefix + line;
}

export function r2jadxIndentLine(line: string, level: number): string {
	const code = r2jadxDisplayLine(line);
	if (code.length === 0) {
		return "";
	}
	return r2jadxConfig.indent ? " ".repeat(level * 4) + code : code;
}

const JAVA_TOKENS = /^0x[\da-f]+(?=\s+\|)|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|\/\/.*|\/\*[\s\S]*?\*\/|\b(?:0x[\da-fA-F]+|\d+)\b|\b(?:abstract|assert|boolean|break|byte|case|catch|char|class|const|continue|default|do|double|else|enum|extends|final|finally|float|for|if|implements|import|instanceof|int|interface|long|native|new|null|package|private|protected|public|return|short|static|super|switch|synchronized|this|throw|throws|try|void|volatile|while|true|false)\b/gm;

export function r2jadxFormatOutput(output: string): string {
	if (!output || !r2jadxConfig.color || Number(r2cmd("e scr.color")) === 0) {
		return output;
	}
	return output.replace(JAVA_TOKENS, (token, index: number) => {
		if (token.startsWith("0x") && (index === 0 || output[index - 1] === "\n")) {
			return token;
		}
		const color = token.startsWith("/") ? 90 : /^["']/.test(token) ? 33 : /^\d/.test(token) ? 32 : 36;
		return "\x1b[" + color + "m" + token + "\x1b[0m";
	});
}
