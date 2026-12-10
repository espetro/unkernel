// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// wasm binary section walking, shared by the kernel bundle and patch tools.
// Universal: no Node or DOM APIs.

const textDecoder = new TextDecoder();

/** Split a wasm binary into its sections: [id, section start, payload start, section end]. */
export function moduleSections(w: Uint8Array): [number, number, number, number][] {
	if (w.length < 8 || w[0] !== 0 || w[1] !== 0x61 || w[2] !== 0x73 || w[3] !== 0x6d) throw new Error("wasm module: bad magic");
	let p = 8;
	const out: [number, number, number, number][] = [];
	while (p < w.length) {
		const start = p, id = w[p++]!;
		let size = 0, s = 1, c: number;
		do { c = w[p++]!; size += (c & 0x7f) * s; s *= 128; } while (c & 0x80);
		out.push([id, start, p, p + size]);
		p += size;
	}
	return out;
}

/** A custom section's name and the offset of its data. */
export function customSectionName(w: Uint8Array, payload: number, end: number): [string, number] {
	let p = payload, n = 0, s = 1, c: number;
	do { c = w[p++]!; n += (c & 0x7f) * s; s *= 128; } while (c & 0x80);
	if (p + n > end) throw new Error("wasm custom section: bad name");
	return [textDecoder.decode(w.subarray(p, p + n)), p + n];
}

/** The payloads of a wasm binary's custom sections named `name`, as views into `bytes`. */
export function wasmCustomSections(bytes: Uint8Array, name: string): Uint8Array[] {
	const out: Uint8Array[] = [];
	for (const [id, , payload, end] of moduleSections(bytes)) {
		if (id !== 0) continue;
		const [sectionName, data] = customSectionName(bytes, payload, end);
		if (sectionName === name) out.push(bytes.subarray(data, end));
	}
	return out;
}
