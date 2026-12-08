// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Small strict HTTP/1.x request-framing helpers shared by host-side network
// adapters. The parser copies only control bytes; fixed and chunked bodies
// stream through as pass emissions. It is not a general HTTP implementation:
// ambiguous framing, unsupported transfer codings, invalid characters and
// oversized control sections fail closed. Request targets are deliberately
// limited to canonical origin-form paths (or the CONNECT/OPTIONS special
// forms): absolute-form, percent-encoded paths, backslashes and dot segments
// are rejected because policy matching cannot know how an upstream framework
// would normalize them.

export interface HttpRequestMeta {
	method: string;
	target: string;
	path: string;
	version: string;
	headers: [string, string][];
}

export type Http11ParserEmission =
	| { type: "head"; raw: Uint8Array; meta: HttpRequestMeta }
	| { type: "pass"; data: Uint8Array };

export const latin1Decode = (u8: Uint8Array): string => String.fromCharCode(...u8);
export const latin1Encode = (text: string): Uint8Array => {
	const out = new Uint8Array(text.length);
	for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
	return out;
};
export const concat = (parts: Uint8Array[]): Uint8Array => {
	let len = 0;
	for (const p of parts) len += p.length;
	const out = new Uint8Array(len);
	let at = 0;
	for (const p of parts) { out.set(p, at); at += p.length; }
	return out;
};

export function parseHead(raw: Uint8Array): HttpRequestMeta | undefined {
	const text = latin1Decode(raw.subarray(0, raw.length - 4));
	const lines = text.split("\r\n");
	const start = lines.shift();
	if (!start) return undefined;
	const parts = start.split(" ");
	if (parts.length !== 3 || !parts[2]?.startsWith("HTTP/")) return undefined;
	const [method, target, version] = parts as [string, string, string];
	if (!/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(method) || !/^HTTP\/1\.[01]$/.test(version) || /[\x00-\x20\x7f]/.test(target)) return undefined;
	let path: string;
	if (target === "*") path = "*";
	else if (method === "CONNECT" && !target.includes("/")) path = target;
	else if (target.startsWith("/")) {
		path = target.split("?", 1)[0] || "/";
		const segments = path.split("/");
		if (path.includes("%") || path.includes("\\") || segments.includes(".") || segments.includes("..") || segments.slice(1, -1).includes("")) return undefined;
	} else return undefined;
	const headers: [string, string][] = [];
	for (const line of lines) {
		const colon = line.indexOf(":");
		if (colon <= 0) return undefined;
		const name = line.slice(0, colon);
		const value = line.slice(colon + 1).replace(/^[\t ]+/, "").replace(/[\t ]+$/, "");
		if (!/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(name) || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) return undefined;
		headers.push([name, value]);
	}
	return { method, target, path, version, headers };
}

export function serializeHead(meta: HttpRequestMeta): Uint8Array {
	return latin1Encode(`${meta.method} ${meta.target} ${meta.version}\r\n${meta.headers.map(([n, v]) => `${n}: ${v}\r\n`).join("")}\r\n`);
}

type BodyState =
	| { kind: "head" }
	| { kind: "length"; remaining: number }
	| { kind: "chunk-size" }
	| { kind: "chunk-data"; remaining: number }
	| { kind: "chunk-end"; needed: number }
	| { kind: "trailers" }
	| { kind: "opaque" };

/** Incremental HTTP/1 request-framing parser. It copies only control bytes; bodies stream through. */
export class Http11RequestParser {
	private state: BodyState = { kind: "head" };
	private control: Uint8Array[] = [];
	private controlLen = 0;
	private tail: number[] = [];
	private readonly maxHeadBytes: number;
	constructor(maxHeadBytes: number) {
		this.maxHeadBytes = maxHeadBytes;
	}

	private pushControlByte(byte: Uint8Array): void {
		this.control.push(byte.slice(0, 1));
		this.controlLen++;
		this.tail.push(byte[0]!);
		if (this.tail.length > 4) this.tail.shift();
		const limit = this.state.kind === "chunk-size" || this.state.kind === "chunk-end" ? 1024 : this.maxHeadBytes;
		if (this.controlLen > limit) throw new Error(this.state.kind === "head" ? "HTTP request head too large" : "invalid HTTP control bytes");
	}

	private controlEndsWith(text: string): boolean {
		const bytes = latin1Encode(text);
		if (this.controlLen < bytes.length || this.tail.length < bytes.length) return false;
		const at = this.tail.length - bytes.length;
		for (let i = 0; i < bytes.length; i++) if (this.tail[at + i] !== bytes[i]) return false;
		return true;
	}

	private takeControl(): Uint8Array {
		const out = concat(this.control);
		this.control = [];
		this.controlLen = 0;
		this.tail = [];
		return out;
	}

	private bodyState(meta: HttpRequestMeta): BodyState {
		if (meta.method === "CONNECT" || meta.headers.some(([n, v]) => n.toLowerCase() === "upgrade" || (n.toLowerCase() === "connection" && v.toLowerCase().split(",").map((x) => x.trim()).includes("upgrade")))) return { kind: "opaque" };
		const transfers = meta.headers.filter(([n]) => n.toLowerCase() === "transfer-encoding");
		if (transfers.length > 1) throw new Error("conflicting Transfer-Encoding headers");
		if (meta.headers.filter(([n]) => n.toLowerCase() === "host").length > 1) throw new Error("conflicting Host headers");
		const transfer = transfers[0]?.[1]?.toLowerCase() ?? "";
		const lengths = meta.headers.filter(([n]) => n.toLowerCase() === "content-length");
		if (lengths.length > 1) throw new Error("conflicting Content-Length headers");
		if (transfer) {
			const tokens = transfer.split(",").map((x) => x.trim()).filter(Boolean);
			if (tokens.length !== 1 || tokens[0] !== "chunked") throw new Error("unsupported Transfer-Encoding");
			if (lengths.length) throw new Error("chunked body with Content-Length");
			return { kind: "chunk-size" };
		}
		const length = lengths[0]?.[1];
		if (length === undefined) return { kind: "head" };
		if (!/^\d+$/.test(length)) throw new Error("invalid Content-Length");
		const n = Number(length);
		if (!Number.isSafeInteger(n)) throw new Error("invalid Content-Length");
		return n ? { kind: "length", remaining: n } : { kind: "head" };
	}

	feed(data: Uint8Array): Http11ParserEmission[] {
		const out: Http11ParserEmission[] = [];
		let rest = data;
		while (rest.length) {
			if (this.state.kind === "length") {
				const n = Math.min(rest.length, this.state.remaining);
				if (n) out.push({ type: "pass", data: rest.slice(0, n) });
				this.state.remaining -= n;
				rest = rest.subarray(n);
				if (this.state.remaining === 0) this.state = { kind: "head" };
				continue;
			}
			if (this.state.kind === "chunk-data") {
				const n = Math.min(rest.length, this.state.remaining);
				if (n) out.push({ type: "pass", data: rest.slice(0, n) });
				this.state.remaining -= n;
				rest = rest.subarray(n);
				if (this.state.remaining === 0) this.state = { kind: "chunk-end", needed: 2 };
				continue;
			}
			if (this.state.kind === "opaque") {
				out.push({ type: "pass", data: rest });
				break;
			}

			const kind = this.state.kind;
			this.pushControlByte(rest.slice(0, 1));
			rest = rest.subarray(1);
			if (kind === "head") {
				if (!this.controlEndsWith("\r\n\r\n")) continue;
				const control = this.takeControl();
				const meta = parseHead(control);
				if (!meta) throw new Error("invalid HTTP request head");
				out.push({ type: "head", raw: control, meta });
				this.state = this.bodyState(meta);
				continue;
			}
			if (kind === "chunk-size") {
				if (!this.controlEndsWith("\r\n")) continue;
				const control = this.takeControl();
				const line = latin1Decode(control.subarray(0, control.length - 2)).split(";", 1)[0]!.trim();
				if (!/^[0-9a-fA-F]+$/.test(line)) throw new Error("invalid chunk size");
				const size = Number.parseInt(line, 16);
				if (!Number.isSafeInteger(size)) throw new Error("invalid chunk size");
				out.push({ type: "pass", data: control });
				this.state = size === 0 ? { kind: "trailers" } : { kind: "chunk-data", remaining: size };
				continue;
			}
			if (kind === "chunk-end") {
				if (this.controlLen < 2) continue;
				const control = this.takeControl();
				if (control[0] !== 13 || control[1] !== 10) throw new Error("invalid chunked body");
				out.push({ type: "pass", data: control });
				this.state = { kind: "chunk-size" };
				continue;
			}
			if (kind === "trailers") {
				const emptyDone = this.controlLen === 2 && this.tail[0] === 13 && this.tail[1] === 10;
				const done = emptyDone || (this.controlLen >= 4 && this.controlEndsWith("\r\n\r\n"));
				if (!done) continue;
				const control = this.takeControl();
				out.push({ type: "pass", data: control });
				this.state = { kind: "head" };
			}
		}
		return out;
	}
}
