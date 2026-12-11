// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Measure the process-local derived-SMP kernel cache against the real
// bundled kernel:
//
//   node test/kpatch-cache-bench.ts
//   KPATCH_BUNDLE=/path/to/unkernel.wasm node test/kpatch-cache-bench.ts
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { clearSmpKernelCache, smpKernelCacheStats, smpKernelFromBundle } from "../js/core/kpatch.ts";

const fallback = fileURLToPath(new URL("../vendor/build/bundle/unkernel.wasm", import.meta.url));
const file = process.env.KPATCH_BUNDLE ?? fallback;
if (!existsSync(file)) {
	console.log(`kernel bundle not found: ${file}`);
	console.log("set KPATCH_BUNDLE to a release bundle to run this benchmark");
	process.exit(0);
}
const bundle = new Uint8Array(readFileSync(file));

const median = (values: number[]) => values.slice().sort((a, b) => a - b)[Math.floor(values.length / 2)]!;
const fmt = (values: number[]) => `${median(values).toFixed(1)} ms median (${values.map((v) => v.toFixed(1)).join(", ")})`;

// Warm the JavaScript paths without filling the verified cache.
for (let i = 0; i < 3; i++) await smpKernelFromBundle(bundle, { verify: false });

const misses: number[] = [], hits: number[] = [], unsafe: number[] = [];
for (let i = 0; i < 8; i++) {
	clearSmpKernelCache();
	let t = performance.now();
	await smpKernelFromBundle(bundle);
	misses.push(performance.now() - t);
	t = performance.now();
	await smpKernelFromBundle(bundle);
	hits.push(performance.now() - t);
	clearSmpKernelCache();
	t = performance.now();
	await smpKernelFromBundle(bundle, { verify: false });
	unsafe.push(performance.now() - t);
}
console.log(`bundle ${file}: ${(bundle.length / 1024 / 1024).toFixed(1)} MiB`);
console.log(`verified miss: ${fmt(misses)}`);
console.log(`verified hit:  ${fmt(hits)}`);
console.log(`verify false:  ${fmt(unsafe)}`);
console.log("cache stats:", smpKernelCacheStats());
