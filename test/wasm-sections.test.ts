// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Byte-level wasm custom-section readers used before compiling the kernel.
//
//   node --test test/wasm-sections.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { bundledBoot, bundledBootBytes, moduleIsMemory64, moduleIsMemory64Bytes } from "../js/core/kernel.ts";

const text = new TextEncoder();
const uleb = (n: number): number[] => {
	const out: number[] = [];
	do {
		const b = n & 0x7f;
		n >>= 7;
		out.push(n ? b | 0x80 : b);
	} while (n);
	return out;
};
const custom = (name: string, payload: number[]): number[] => {
	const nameBytes = [...text.encode(name)];
	const body = [...uleb(nameBytes.length), ...nameBytes, ...payload];
	return [0, ...uleb(body.length), ...body];
};
const moduleBytes = (...sections: number[][]): Uint8Array => new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...sections.flat()]);
const targetFeatures = (...features: string[]): number[] => [
	...uleb(features.length),
	...features.flatMap((feature) => {
		const bytes = [...text.encode(feature)];
		return [0x2b, ...uleb(bytes.length), ...bytes];
	}),
];

test("reads bundled boot custom sections without compiling the module", () => {
	const initrd = [...text.encode("initrd-bytes")];
	const cmdline = [...text.encode("console=hvc0 rdinit=/init")];
	const datadisk = [1, 2, 3, 4];
	const bytes = moduleBytes(
		custom("unkernel.initrd", initrd),
		custom("unkernel.cmdline", cmdline),
		custom("unkernel.datadisk", datadisk),
	);
	const bundled = bundledBootBytes(bytes);
	assert.deepEqual([...bundled.initrd!], initrd);
	assert.equal(bundled.cmdline, "console=hvc0 rdinit=/init");
	assert.deepEqual([...bundled.datadisk!], datadisk);
});

test("reads target feature custom sections without compiling the module", () => {
	assert.equal(moduleIsMemory64Bytes(moduleBytes(custom("target_features", targetFeatures("memory64")))), true);
	assert.equal(moduleIsMemory64Bytes(moduleBytes(custom("target_features", targetFeatures("mutable-globals")))), false);
	assert.equal(moduleIsMemory64Bytes(moduleBytes()), true);
});

test("byte readers match the engine's custom sections on the bundled kernel", async (t) => {
	const file = new URL("../js/unkernel.wasm", import.meta.url);
	if (!existsSync(file)) return t.skip("no bundled kernel build");
	const bytes = readFileSync(file);
	const module = await WebAssembly.compile(bytes as Uint8Array<ArrayBuffer>);
	const fromBytes = bundledBootBytes(bytes);
	const fromModule = bundledBoot(module);
	assert.deepEqual([...(fromBytes.initrd ?? [])], [...(fromModule.initrd ?? [])]);
	assert.equal(fromBytes.cmdline, fromModule.cmdline);
	assert.deepEqual([...(fromBytes.datadisk ?? [])], [...(fromModule.datadisk ?? [])]);
	assert.equal(moduleIsMemory64Bytes(bytes), moduleIsMemory64(module));
});
