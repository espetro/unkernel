// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Kernel wasm payload composition budget. This is a measurement harness, not
// a CI test: point it at a built or released unkernel.wasm. It parses wasm
// sections directly, reports their raw and compressed payload bytes, and
// groups the large custom sections that determine first-download cost.
//
//   node test/kernel-payload-bench.ts [unkernel.wasm]

import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const file = path.resolve(process.argv[2] ?? path.join(root, "dist/unkernel.wasm"));
assert.ok(statSync(file, { throwIfNoEntry: false })?.isFile(), `missing kernel wasm ${file}`);
const wasm = readFileSync(file);
assert.deepEqual([...wasm.subarray(0, 4)], [0, 0x61, 0x73, 0x6d], `${file} is not a wasm binary`);

interface SectionMeasurement {
	id: number;
	kind: string;
	name?: string;
	bytes: number;
	gzipBytes: number;
	brotliBytes: number;
}

const sectionKinds = new Map<number, string>([
	[0, "custom"],
	[1, "type"],
	[2, "import"],
	[3, "function"],
	[4, "table"],
	[5, "memory"],
	[6, "global"],
	[7, "export"],
	[8, "start"],
	[9, "element"],
	[10, "code"],
	[11, "data"],
	[12, "data-count"],
	[13, "tag"],
]);

function readU32(bytes: Uint8Array, at: { offset: number }): number {
	let value = 0;
	let shift = 0;
	for (;;) {
		assert.ok(at.offset < bytes.byteLength, "truncated LEB128 section size");
		const byte = bytes[at.offset++]!;
		value += (byte & 0x7f) * 2 ** shift;
		if ((byte & 0x80) === 0) {
			assert.ok(Number.isSafeInteger(value) && value <= 0xffffffff, "section size is not u32");
			return value;
		}
		shift += 7;
		assert.ok(shift < 35, "overlong LEB128 section size");
	}
}

function compressed(bytes: Uint8Array): { gzipBytes: number; brotliBytes: number } {
	return {
		gzipBytes: gzipSync(bytes, { level: 9 }).byteLength,
		brotliBytes: brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } }).byteLength,
	};
}

const sections: SectionMeasurement[] = [];
const at = { offset: 8 };
while (at.offset < wasm.byteLength) {
	const id = wasm[at.offset++]!;
	const size = readU32(wasm, at);
	const end = at.offset + size;
	assert.ok(end <= wasm.byteLength, `section ${id} extends beyond the file`);
	const contentOffset = at.offset;
	let name: string | undefined;
	if (id === 0) {
		const nameLength = readU32(wasm, at);
		const nameEnd = at.offset + nameLength;
		assert.ok(nameEnd <= end, "custom-section name extends beyond its section");
		name = new TextDecoder().decode(wasm.subarray(at.offset, nameEnd));
	}
	const payload = wasm.subarray(contentOffset, end);
	sections.push({ id, kind: sectionKinds.get(id) ?? `unknown-${id}`, ...(name === undefined ? {} : { name }), bytes: payload.byteLength, ...compressed(payload) });
	at.offset = end;
}
assert.equal(at.offset, wasm.byteLength);
assert.ok(sections.some((section) => section.id === 10 && section.bytes > 0), "kernel wasm has no code section");


function totalFor(values: SectionMeasurement[]): { bytes: number; gzipBytes: number; brotliBytes: number } {
	const out = { bytes: 0, gzipBytes: 0, brotliBytes: 0 };
	for (const value of values) {
		out.bytes += value.bytes;
		out.gzipBytes += value.gzipBytes;
		out.brotliBytes += value.brotliBytes;
	}
	return out;
}

const groups = {
	executableCode: totalFor(sections.filter((value) => value.id === 10)),
	linearMemoryData: totalFor(sections.filter((value) => value.id === 11)),
	baseInitramfs: totalFor(sections.filter((value) => value.name === "unkernel.initrd")),
	smpPatch: totalFor(sections.filter((value) => value.name === "unkernel.kernel.smp.kwpatch")),
	bundledDataDisk: totalFor(sections.filter((value) => value.name === "unkernel.datadisk")),
	bundleCommandLine: totalFor(sections.filter((value) => value.name === "unkernel.cmdline")),
	customMetadata: totalFor(sections.filter((value) => value.id === 0 && !value.name?.startsWith("unkernel."))),
	otherSections: totalFor(sections.filter((value) => value.id !== 0 && value.id !== 10 && value.id !== 11)),
};
const payloadTotals = totalFor(sections);
const mib = (bytes: number) => Number((bytes / 1048576).toFixed(3));
const percent = (part: number, whole: number) => Number((part * 100 / whole).toFixed(1));

function printable(value: { bytes: number; gzipBytes: number; brotliBytes: number }): { miB: number; gzipMiB: number; brotliMiB: number; gzipShareOfKernelPercent: number } {
	return {
		miB: mib(value.bytes),
		gzipMiB: mib(value.gzipBytes),
		brotliMiB: mib(value.brotliBytes),
		gzipShareOfKernelPercent: percent(value.gzipBytes, payloadTotals.gzipBytes),
	};
}

console.log(JSON.stringify({
	file,
	wasmBytes: wasm.byteLength,
	note: "section payload bytes include custom-section names; gzip/brotli quality-9 sizes are per-section sums and do not capture cross-section compression redundancy",
	groups: Object.fromEntries(Object.entries(groups).map(([name, value]) => [name, printable(value)])),
	sections: sections.map((value) => ({
		kind: value.kind,
		...(value.name === undefined ? {} : { name: value.name }),
		miB: mib(value.bytes),
		gzipMiB: mib(value.gzipBytes),
		brotliMiB: mib(value.brotliBytes),
	})),
	totals: {
		sectionPayloadMiB: mib(payloadTotals.bytes),
		sectionPayloadGzipMiB: mib(payloadTotals.gzipBytes),
		sectionPayloadBrotliMiB: mib(payloadTotals.brotliBytes),
		wasmHeaderAndSectionFramingBytes: wasm.byteLength - payloadTotals.bytes,
		smpPatchShareOfWholeKernelPercent: percent(groups.smpPatch.bytes, wasm.byteLength),
		smpPatchShareOfCompressedSectionsPercent: percent(groups.smpPatch.gzipBytes, payloadTotals.gzipBytes),
	},
}, null, 2));
