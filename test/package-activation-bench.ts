// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Package and first-activation byte budget for the built distribution. This
// is a measurement harness, not a CI test: run `pnpm build` first. It walks
// the static ESM import closure of each entry, keeps dynamic renderer/shader
// assets out of the core first-boot profiles, and reports uncompressed,
// gzip and brotli byte sums.
//
//   node test/package-activation-bench.ts

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dist = path.join(root, "dist");
assert.ok(statSync(dist, { throwIfNoEntry: false })?.isDirectory(), "dist is missing; run pnpm build first");

interface FileMeasurement {
	file: string;
	bytes: number;
	gzipBytes: number;
	brotliBytes: number;
}

interface ProfileMeasurement {
	files: number;
	bytes: number;
	gzipBytes: number;
	brotliBytes: number;
}

const cache = new Map<string, FileMeasurement>();

function measure(file: string): FileMeasurement {
	const normalized = path.normalize(file);
	const cached = cache.get(normalized);
	if (cached) return cached;
	const bytes = readFileSync(path.join(dist, normalized));
	const measured = {
		file: normalized,
		bytes: bytes.byteLength,
		gzipBytes: gzipSync(bytes, { level: 9 }).byteLength,
		brotliBytes: brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } }).byteLength,
	};
	cache.set(normalized, measured);
	return measured;
}

function sum(files: Iterable<string>): ProfileMeasurement {
	const unique = [...new Set(files)].sort();
	const out = { files: unique.length, bytes: 0, gzipBytes: 0, brotliBytes: 0 };
	for (const file of unique) {
		const measured = measure(file);
		out.bytes += measured.bytes;
		out.gzipBytes += measured.gzipBytes;
		out.brotliBytes += measured.brotliBytes;
	}
	return out;
}

function staticImports(file: string): string[] {
	const source = readFileSync(path.join(dist, file), "utf8");
	const out: string[] = [];
	// Static import/export-from statements in rolldown output. Dynamic import()
	// is deliberately excluded: optional renderers/shaders are not first-boot bytes.
	const pattern = /(?:import|export)\s*(?!\()(?:[^'";]*?\sfrom\s*)?["']([^"']+)["']/g;
	for (const match of source.matchAll(pattern)) {
		const specifier = match[1]!;
		if (!specifier.startsWith("./") && !specifier.startsWith("../")) continue;
		out.push(path.normalize(path.join(path.dirname(file), specifier)));
	}
	return out;
}

function closure(entry: string): string[] {
	const seen = new Set<string>();
	const visit = (file: string) => {
		if (seen.has(file)) return;
		seen.add(file);
		assert.ok(statSync(path.join(dist, file), { throwIfNoEntry: false })?.isFile(), `${entry} imports missing dist file ${file}`);
		for (const imported of staticImports(file)) visit(imported);
	};
	visit(entry);
	return [...seen];
}

function allDistFiles(dir = "."): string[] {
	const out: string[] = [];
	for (const name of readdirSync(path.join(dist, dir), { withFileTypes: true })) {
		const relative = path.normalize(path.join(dir, name.name));
		if (name.isDirectory()) out.push(...allDistFiles(relative));
		else if (name.isFile()) out.push(relative);
	}
	return out;
}

const nodeCore = closure("node.mjs");
// cli.mjs is a thin executable wrapper. It loads this implementation chunk
// through a top-level dynamic import before parsing arguments, so include it
// in the CLI runtime profile.
const cliCore = [...closure("cli.mjs"), ...closure("_chunks/cli-imports.mjs")];
const webCore = closure("web.mjs");
const kernel = ["unkernel.wasm"];
const glRuntime = ["virgl.mjs", "virgl.wasm"];
const vkRuntime = ["_chunks/vk-host.mjs", "_chunks/vk-shader.mjs", "kwvk-naga.wasm"];

const profiles = {
	packageDistPayload: sum(allDistFiles()),
	nodeRuntimeWithKernel: sum([...nodeCore, ...kernel]),
	cliRuntimeWithKernel: sum([...cliCore, ...kernel]),
	webFirstBootDownload: sum([...webCore, ...kernel]),
	webGlAdditional: sum(glRuntime),
	webVkAdditional: sum(vkRuntime),
};

assert.ok(nodeCore.includes("_chunks/core.mjs"), "node closure should include the core chunk");
assert.ok(cliCore.includes("_chunks/core.mjs"), "cli closure should include the core chunk");
assert.ok(webCore.includes("_chunks/core.mjs"), "web closure should include the core chunk");
assert.ok(!webCore.includes("virgl.mjs") && !webCore.includes("kwvk-naga.wasm"), "optional renderer/shader assets must stay out of the first-boot closure");
for (const file of [...glRuntime, ...vkRuntime]) assert.ok(statSync(path.join(dist, file), { throwIfNoEntry: false })?.isFile(), `missing optional runtime file ${file}`);

const mib = (bytes: number) => Number((bytes / 1048576).toFixed(3));
const percent = (part: number, whole: number) => Number((part * 100 / whole).toFixed(1));
const printable = Object.fromEntries(Object.entries(profiles).map(([name, value]) => [name, {
	files: value.files,
	miB: mib(value.bytes),
	gzipMiB: mib(value.gzipBytes),
	brotliMiB: mib(value.brotliBytes),
}]));

const largestFiles = [...cache.values()]
	.sort((a, b) => b.bytes - a.bytes)
	.slice(0, 8)
	.map((value) => ({ file: value.file, miB: mib(value.bytes), gzipMiB: mib(value.gzipBytes), brotliMiB: mib(value.brotliBytes) }));

const kernelSha256 = createHash("sha256").update(readFileSync(path.join(dist, "unkernel.wasm"))).digest("hex");

console.log(JSON.stringify({
	kernelSha256,
	note: "compressed sizes are per-file sums with brotli quality 9, not an npm tarball measurement; browser first-boot excludes dynamic GL/Vulkan assets",
	profiles: printable,
	largestFiles,
	shares: {
		optionalGlShareOfPackagePercent: percent(profiles.webGlAdditional.bytes, profiles.packageDistPayload.bytes),
		optionalVkShareOfPackagePercent: percent(profiles.webVkAdditional.bytes, profiles.packageDistPayload.bytes),
		optionalGlVkShareOfPackageGzipPercent: percent(profiles.webGlAdditional.gzipBytes + profiles.webVkAdditional.gzipBytes, profiles.packageDistPayload.gzipBytes),
		kernelShareOfWebFirstBootPercent: percent(measure("unkernel.wasm").bytes, profiles.webFirstBootDownload.bytes),
		kernelShareOfWebFirstBootGzipPercent: percent(measure("unkernel.wasm").gzipBytes, profiles.webFirstBootDownload.gzipBytes),
		kernelShareOfWebFirstBootBrotliPercent: percent(measure("unkernel.wasm").brotliBytes, profiles.webFirstBootDownload.brotliBytes),
	},
}, null, 2));
