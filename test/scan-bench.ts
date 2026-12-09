// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Scanner cost smoke benchmark: a synthetic TypeScript package tree, scanned
// repeatedly with no kernel boot. Not a throughput promise; it exists so a
// regression in file walking/parsing is visible before review.
//
//   node test/scan-bench.ts

import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { scanWorkload } from "../js/node/scan.ts";


function tarEntry(name: string, data: Buffer): Buffer {
	const header = Buffer.alloc(512);
	header.write(name, 0, "utf8");
	header.write(data.byteLength.toString(8).padStart(11, "0"), 124, "ascii");
	header[156] = 48;
	header.write("ustar", 257, "ascii");
	return Buffer.concat([header, data, Buffer.alloc((512 - data.byteLength % 512) % 512)]);
}

const dir = mkdtempSync(path.join(tmpdir(), "unkernel-scan-bench-"));
try {
	writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "bench", type: "module", dependencies: { fastify: "latest" } }));
	const lockEntries: Record<string, object> = {};
	for (let i = 0; i < 5000; i++) lockEntries[`node_modules/pkg-${i}`] = { version: "1.0.0" };
	lockEntries["node_modules/sharp-cli"] = { version: "1.0.0" };
	writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: lockEntries }));
	writeFileSync(path.join(dir, "tsconfig.json"), "{}");
	mkdirSync(path.join(dir, "src"));
	for (let i = 0; i < 500; i++) {
		writeFileSync(path.join(dir, "src", `m${i}.ts`), `import { readFile } from 'node:fs/promises';\nexport const v${i}: number = ${i};\nexport async function f${i}(): Promise<number> { return v${i}; }\n`);
	}
	const rounds = 25;
	const times: number[] = [];
	let scanned = 0, bytes = 0;
	for (let i = 0; i < rounds; i++) {
		const start = performance.now();
		const report = await scanWorkload(dir);
		times.push(performance.now() - start);
		scanned = report.stats.filesScanned;
		bytes = report.stats.bytesScanned;
	}
	times.sort((a, b) => a - b);
	const median = times[Math.floor(times.length / 2)]!;
	const mean = times.reduce((a, b) => a + b, 0) / times.length;
	console.log(`${rounds} scans of a ${scanned}-file TypeScript package (${bytes} bytes), 2026-12-08`);
	console.log(`median ${median.toFixed(2)} ms, mean ${mean.toFixed(2)} ms`);

	const layer = Buffer.alloc(64 * 1024 * 1024, 1);
	const config = Buffer.from(JSON.stringify({ architecture: "arm64", os: "linux" }));
	const manifest = Buffer.from(JSON.stringify([{ Config: "config.json", RepoTags: [], Layers: ["layer.tar"] }]));
	const image = path.join(dir, "large-image.tar");
	writeFileSync(image, Buffer.concat([tarEntry("manifest.json", manifest), tarEntry("config.json", config), tarEntry("layer.tar", layer), Buffer.alloc(1024)]));
	const imageTimes: number[] = [];
	for (let i = 0; i < 5; i++) {
		const start = performance.now();
		await scanWorkload(image);
		imageTimes.push(performance.now() - start);
	}
	imageTimes.sort((a, b) => a - b);
	console.log(`5 scans of a 64 MiB Docker archive stream: median ${imageTimes[2]!.toFixed(2)} ms, mean ${(imageTimes.reduce((a, b) => a + b, 0) / imageTimes.length).toFixed(2)} ms`);
} finally {
	rmSync(dir, { recursive: true, force: true });
}
