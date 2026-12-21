// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Fixture tests for the static migration scanner. The scanner must report
// evidence and uncertainty, never claim runtime compatibility it has not
// measured.
//
//   node --test test/scan.test.ts

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { scanReportMarkdown, scanWorkload, type ScanReport, type ScanRoute } from "../js/node/scan.ts";

function tempdir(): string {
	return mkdtempSync(path.join(tmpdir(), "unkernel-scan-"));
}

function elf(machine: number, dynamic = false): Buffer {
	const b = Buffer.alloc(120);
	b.writeUInt32BE(0x7f454c46, 0);
	b[4] = 2; // 64-bit
	b[5] = 1; // little-endian
	b[6] = 1;
	b.writeUInt16LE(2, 16);
	b.writeUInt16LE(machine, 18);
	b.writeUInt32LE(1, 20);
	b.writeBigUInt64LE(64n, 32);
	b.writeUInt16LE(64, 52);
	b.writeUInt16LE(56, 54);
	b.writeUInt16LE(1, 56);
	b.writeUInt32LE(dynamic ? 3 : 1, 64);
	return b;
}

function leb(value: number): Buffer {
	const out: number[] = [];
	do {
		let byte = value % 128;
		value = Math.floor(value / 128);
		if (value) byte |= 0x80;
		out.push(byte);
	} while (value);
	return Buffer.from(out);
}

function wasmString(value: string): Buffer {
	const data = Buffer.from(value);
	return Buffer.concat([leb(data.byteLength), data]);
}

function wasmSection(id: number, payload: Buffer): Buffer {
	return Buffer.concat([Buffer.from([id]), leb(payload.byteLength), payload]);
}

function wasmModule(imports: Array<[string, string, number?, number?]>, exports: string[] = []): Buffer {
	const importPayloads = imports.map(([module, name, kind = 0, memoryFlags = 3]) => {
		const descriptor = kind === 2 ? Buffer.concat([Buffer.from([memoryFlags]), leb(1), ...(memoryFlags & 1 ? [leb(1)] : [])]) : Buffer.from([0]);
		return Buffer.concat([wasmString(module), wasmString(name), Buffer.from([kind]), descriptor]);
	});
	const typeSection = wasmSection(1, Buffer.concat([leb(1), Buffer.from([0x60, 0, 0])]));
	const importSection = wasmSection(2, Buffer.concat([leb(importPayloads.length), ...importPayloads]));
	const functionSection = wasmSection(3, Buffer.concat([leb(1), leb(0)]));
	const functionIndex = imports.filter(([, , kind = 0]) => kind === 0).length;
	const exportPayloads = exports.map((name) => Buffer.concat([wasmString(name), Buffer.from([0]), leb(functionIndex)]));
	const exportSection = exports.length ? wasmSection(7, Buffer.concat([leb(exportPayloads.length), ...exportPayloads])) : Buffer.alloc(0);
	const body = Buffer.concat([leb(2), leb(0), Buffer.from([0x0b])]);
	const codeSection = wasmSection(10, Buffer.concat([leb(1), body]));
	const module = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), typeSection, importSection, functionSection, exportSection, codeSection]);
	new WebAssembly.Module(module); // keep every synthetic positive fixture a valid core module
	return module;
}

function wasmComponent(): Buffer {
	return Buffer.from([0, 0x61, 0x73, 0x6d, 0x0d, 0, 1, 0]);
}

function route(report: ScanReport, name: ScanRoute) {
	const r = report.routes.find((x) => x.route === name);
	assert.ok(r, `missing ${name} route`);
	return r;
}

function codes(report: ScanReport): string[] {
	return report.diagnostics.map((d) => d.code);
}

test("an aarch64 Linux ELF routes to unkernel", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "tool");
		writeFileSync(file, elf(183));
		const report = await scanWorkload(file);
		assert.equal(report.target.architecture, "aarch64");
		assert.equal(route(report, "unkernel").fit, "recommended");
		assert.ok(codes(report).includes("UKSCAN002"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("an x86-64 Linux ELF routes remote-native first and keeps unkernel a fallback", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "tool");
		writeFileSync(file, elf(62, true));
		const report = await scanWorkload(file);
		assert.equal(report.target.architecture, "x86_64");
		assert.equal(route(report, "remote-native").fit, "recommended");
		assert.equal(route(report, "unkernel").fit, "fallback");
		assert.ok(codes(report).includes("UKSCAN001"));
		assert.ok(codes(report).includes("UKSCAN003"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a WASI module routes to host-side WASI acceleration", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "tool.wasm");
		writeFileSync(file, wasmModule([["wasi_snapshot_preview1", "fd_write"]], ["_start"]));
		const report = await scanWorkload(file);
		assert.equal(report.target.format, "wasm");
		assert.equal(report.target.runtime, "wasi-preview1");
		assert.equal(route(report, "host-wasi").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a preview0-only WASI module is not mislabeled as preview1", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "tool.wasm");
		writeFileSync(file, wasmModule([["wasi_unstable", "fd_write"]], ["_start"]));
		const report = await scanWorkload(file);
		assert.equal(report.target.runtime, "wasi-preview0");
		assert.equal(route(report, "host-wasi").fit, "recommended");
		assert.ok(codes(report).includes("UKSCAN005"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a wasi-threads module records the shared-memory channel boundary", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "threads.wasm");
		writeFileSync(file, wasmModule([
			["wasi_snapshot_preview1", "fd_write"],
			["wasi", "thread-spawn"],
			["env", "memory", 2],
		], ["_start", "wasi_thread_start"]));
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "recommended");
		assert.ok(codes(report).includes("UKSCAN008"));
		assert.ok(!codes(report).includes("UKSCAN009"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("wasi-threads without shared memory or its thread export is blocked before startup", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "threads.wasm");
		const memoryUnshared = wasmModule([
			["wasi_snapshot_preview1", "fd_write"],
			["wasi", "thread-spawn"],
		], ["_start", "wasi_thread_start"]);
		writeFileSync(file, memoryUnshared);
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "blocked");
		assert.match(route(report, "host-wasi").reasons.join(" "), /shared env\.memory/);
		assert.ok(codes(report).includes("UKSCAN011"));

		writeFileSync(file, wasmModule([
			["wasi_snapshot_preview1", "fd_write"],
			["wasi", "thread-spawn"],
			["env", "memory", 2],
		], ["_start"]));
		const missingExport = await scanWorkload(file);
		assert.equal(route(missingExport, "host-wasi").fit, "blocked");
		assert.match(route(missingExport, "host-wasi").reasons.join(" "), /wasi_thread_start/);
		assert.ok(codes(missingExport).includes("UKSCAN012"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("unsupported wasm imports block the strict host-WASI fast path", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "tool.wasm");
		writeFileSync(file, wasmModule([
			["wasi_snapshot_preview1", "fd_write"],
			["env", "host_syscall"],
		], ["_start"]));
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "blocked");
		assert.match(route(report, "host-wasi").reasons.join(" "), /env\.host_syscall/);
		assert.ok(codes(report).includes("UKSCAN009"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a WASI import without a _start function export is not a runnable command", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "library.wasm");
		writeFileSync(file, wasmModule([["wasi_snapshot_preview1", "fd_write"]]));
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "blocked");
		assert.match(route(report, "host-wasi").reasons.join(" "), /_start/);
		assert.ok(codes(report).includes("UKSCAN014"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("an imported wasm64 memory is outside the preview1 host-WASI seam", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "memory64.wasm");
		writeFileSync(file, wasmModule([
			["wasi_snapshot_preview1", "fd_write"],
			["env", "memory", 2, 7],
		], ["_start"]));
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "blocked");
		assert.match(route(report, "host-wasi").reasons.join(" "), /wasm64 memory/);
		assert.ok(codes(report).includes("UKSCAN013"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a wasm component does not masquerade as a preview1 core module", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "component.wasm");
		writeFileSync(file, wasmComponent());
		const report = await scanWorkload(file);
		assert.equal(report.target.runtime, "component");
		assert.equal(route(report, "host-wasi").fit, "blocked");
		assert.ok(codes(report).includes("UKSCAN007"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a raw WASI import string outside the import section is not evidence", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "fake.wasm");
		writeFileSync(file, Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), Buffer.from("wasi_snapshot_preview1")]));
		const report = await scanWorkload(file);
		assert.notEqual(report.target.runtime, "wasi-preview1");
		assert.notEqual(route(report, "host-wasi").fit, "recommended");
		assert.ok(codes(report).includes("UKSCAN010"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a pure _start core module is feasible but not claimed as proven WASI", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "pure.wasm");
		writeFileSync(file, wasmModule([], ["_start"]));
		const report = await scanWorkload(file);
		assert.equal(route(report, "host-wasi").fit, "feasible");
		assert.ok(codes(report).includes("UKSCAN006"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a pure TypeScript Node package routes to Bolo and evaluates scriptc", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", type: "module", scripts: { start: "node dist/index.js" }, dependencies: {} }));
		writeFileSync(path.join(dir, "tsconfig.json"), "{}");
		writeFileSync(path.join(dir, "index.ts"), "export function add(a: number, b: number): number { return a + b; }\n");
		const report = await scanWorkload(dir);
		assert.ok(report.input.forms.includes("node-package"));
		assert.equal(route(report, "bolo").fit, "feasible");
		assert.equal(route(report, "scriptc").fit, "feasible");
		assert.ok(codes(report).includes("UKSCAN104"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("prepare hooks and unbuilt TypeScript module specifiers are explicit migration evidence", async () => {
	const dir = tempdir();
	try {
		mkdirSync(path.join(dir, "src"));
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({
			name: "unbuilt-ts-app",
			type: "module",
			main: "./dist/commonjs/index.js",
			scripts: { prepare: "tshy" },
		}));
		writeFileSync(path.join(dir, "src", "index.ts"), "import { value } from './dep.js';\nconsole.log(value);\n");
		writeFileSync(path.join(dir, "src", "dep.ts"), "export const value = 1;\n");
		const report = await scanWorkload(dir);
		for (const code of ["UKSCAN103", "UKSCAN110", "UKSCAN111"]) assert.ok(codes(report).includes(code), `${code}: ${JSON.stringify(report.diagnostics)}`);
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN103")?.message ?? "", /prepare/);
		assert.equal(route(report, "bolo").fit, "fallback");
		assert.match(route(report, "bolo").reasons.join(" "), /install scripts/);
		assert.match(route(report, "bolo").reasons.join(" "), /unbuilt TypeScript/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("native dependencies and install scripts demote Bolo and explain the risk", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({
			name: "native-app",
			scripts: { postinstall: "node-gyp rebuild" },
			dependencies: { sharp: "latest" },
		}));
		mkdirSync(path.join(dir, "src"));
		writeFileSync(path.join(dir, "src", "server.ts"), "import { createServer } from 'node:http';\nconsole.log(createServer);\n");
		const report = await scanWorkload(dir);
		assert.equal(route(report, "bolo").fit, "fallback");
		assert.equal(route(report, "remote-native").fit, "recommended");
		for (const code of ["UKSCAN102", "UKSCAN103", "UKSCAN105"]) assert.ok(codes(report).includes(code), code);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Node lockfile transitive native evidence is exact-token evidence, not a substring match", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/sharp-cli": {}, "node_modules/leftpad": {} } }));
		const clean = await scanWorkload(dir);
		assert.ok(!codes(clean).includes("UKSCAN109"), JSON.stringify(clean.diagnostics));

		writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ packages: { "node_modules/sharp": {}, "node_modules/leftpad": {} } }));
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN109"), JSON.stringify(report.diagnostics));
		assert.equal(route(report, "bolo").fit, "fallback");
		assert.equal(route(report, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("npm package-lock reachability separates runtime transitive native risk from audit-only packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		const lock = (leftpadDeps: Record<string, string>) => JSON.stringify({
			lockfileVersion: 3,
			packages: {
				"": { dependencies: { leftpad: "latest" } },
				"node_modules/leftpad": { dependencies: leftpadDeps },
				"node_modules/sharp": {},
			},
		});

		writeFileSync(path.join(dir, "package-lock.json"), lock({}));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN109"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN112"), JSON.stringify(unreached.diagnostics));
		assert.equal(route(unreached, "bolo").fit, "feasible");
		assert.equal(route(unreached, "remote-native").fit, "fallback");

		writeFileSync(path.join(dir, "package-lock.json"), lock({ sharp: "latest" }));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "bolo").fit, "fallback");
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("exact-token lockfile fallback does not confuse scoped workspace suffixes with unscoped native packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "file:../localpkg" } }));
		const lock = (snapshot: string) => `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      localpkg:
        specifier: file:../localpkg
        version: file:../localpkg

  packages/lib:
    dependencies:
      '@cutils/sqlite':
        specifier: workspace:*
        version: link:../sqlite

snapshots:

${snapshot}
`;
		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock("  '@cutils/sqlite@link:../sqlite': {}"));
		const clean = await scanWorkload(dir);
		assert.ok(!codes(clean).includes("UKSCAN109"), JSON.stringify(clean.diagnostics));

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock("  '@grpc/grpc-js@1.13.0': {}"));
		const scopedOnly = await scanWorkload(dir);
		assert.ok(!codes(scopedOnly).includes("UKSCAN109"), JSON.stringify(scopedOnly.diagnostics));

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock("  sqlite@5.1.7: {}"));
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN109"), JSON.stringify(report.diagnostics));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("node-gyp-build is native lockfile evidence even in exact-token fallback", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "file:../localpkg" } }));
		writeFileSync(path.join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      localpkg:
        specifier: file:../localpkg
        version: file:../localpkg

snapshots:

  node-gyp-build@4.8.4: {}
`);
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN109"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN112"), JSON.stringify(report.diagnostics));
		assert.equal(route(report, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("bun lockfiles separate runtime transitive native evidence from audit-only packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app" }));
		writeFileSync(path.join(dir, "bun.lock"), `{
  "lockfileVersion": 3,
  "workspaces": {
    "": {
      "name": "app",
    },
    "apps/web": {
      "name": "@app/web",
      "dependencies": {
        "leftpad": "latest",
      },
      "devDependencies": {
        "devtool": "latest",
      },
    },
  },
  "packages": {
    "leftpad": ["leftpad@1.0.0", "", { "dependencies": { "sharp-alias": "0.34.5" } }, "sha512-x"],
    "devtool": ["devtool@1.0.0", "", { "dependencies": { "canvas": "3.0.0" } }, "sha512-d"],
    "sharp-alias": ["sharp@0.34.5", "", {}, "sha512-y"],
    "canvas": ["canvas@3.0.0", "", {}, "sha512-c"],
    "@grpc/grpc-js": ["@grpc/grpc-js@1.13.0", "", {}, "sha512-z"],
  },
}
`);
		const report = await scanWorkload(dir);
		const diagnostic = report.diagnostics.find((item) => item.code === "UKSCAN109");
		assert.ok(diagnostic, JSON.stringify(report.diagnostics));
		assert.match(diagnostic.message, /sharp/);
		assert.match(diagnostic.hint ?? "", /bun lock dependency-edge approximation/);
		assert.doesNotMatch(diagnostic.message, /canvas|grpc/);
		const audit = report.diagnostics.find((item) => item.code === "UKSCAN112");
		assert.ok(audit, JSON.stringify(report.diagnostics));
		assert.match(audit.message, /canvas/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("scoped platform packages are native evidence without flagging wasm bindings", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({
			packages: {
				"": { dependencies: { leftpad: "latest" } },
				"node_modules/leftpad": { dependencies: { "@esbuild/linux-arm64": "latest", "@esbuild/darwin-arm64": "latest", "@tailwindcss/oxide-linux-arm64-gnu": "latest", "@lightningcss/linux-x64-gnu": "latest", "@rolldown/binding-linux-arm64-musl": "latest" } },
				"node_modules/@esbuild/linux-arm64": {},
				"node_modules/@esbuild/darwin-arm64": {},
				"node_modules/@oxc-transform/binding-wasm32-wasi": {},
				"node_modules/@tailwindcss/oxide-linux-arm64-gnu": {},
				"node_modules/@lightningcss/linux-x64-gnu": {},
				"node_modules/@rolldown/binding-linux-arm64-musl": {},
			},
		}));
		const report = await scanWorkload(dir);
		const diagnostic = report.diagnostics.find((item) => item.code === "UKSCAN109");
		assert.ok(diagnostic, JSON.stringify(report.diagnostics));
		assert.match(diagnostic.message, /@esbuild\/\* \(2 platform variants\)/);
		assert.match(diagnostic.message, /@tailwindcss\/oxide-\* \(1 platform variant\)/);
		assert.match(diagnostic.message, /@lightningcss\/\* \(1 platform variant\)/);
		assert.match(diagnostic.message, /@rolldown\/binding-\* \(1 platform variant\)/);
		assert.deepEqual(diagnostic.relatedPackages, ["@esbuild/linux-arm64", "@esbuild/darwin-arm64", "@tailwindcss/oxide-linux-arm64-gnu", "@lightningcss/linux-x64-gnu", "@rolldown/binding-linux-arm64-musl"].sort());
		assert.doesNotMatch(diagnostic.message, /binding-wasm32-wasi/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("npm package-lock workspace packages are runtime roots without root dependencies", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", private: true }));
		writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({
			packages: {
				"": { devDependencies: { devtool: "latest" } },
				"packages/app": { dependencies: { leftpad: "latest" } },
				"node_modules/leftpad": { dependencies: { sharp: "latest" } },
				"node_modules/sharp": {},
				"node_modules/devtool": { dependencies: { canvas: "latest" } },
				"node_modules/canvas": {},
			},
		}));
		const report = await scanWorkload(dir);
		const diagnostic = report.diagnostics.find((item) => item.code === "UKSCAN109");
		assert.ok(diagnostic, JSON.stringify(report.diagnostics));
		assert.match(diagnostic.message, /sharp/);
		assert.doesNotMatch(diagnostic.message, /canvas/);
		assert.match(diagnostic.hint ?? "", /npm lock dependency-edge approximation/);
		const audit = report.diagnostics.find((item) => item.code === "UKSCAN112");
		assert.ok(audit, JSON.stringify(report.diagnostics));
		assert.match(audit.message, /canvas/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("npm workspace links reach workspace dependency edges", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "workspace:*" } }));
		const lock = (deps: Record<string, string>) => JSON.stringify({
			packages: {
				"": { dependencies: { localpkg: "workspace:*" } },
				"node_modules/localpkg": { resolved: "packages/localpkg", link: true },
				"packages/localpkg": { dependencies: deps },
				"node_modules/sharp": {},
			},
		});

		writeFileSync(path.join(dir, "package-lock.json"), lock({}));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN109"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN112"), JSON.stringify(unreached.diagnostics));

		writeFileSync(path.join(dir, "package-lock.json"), lock({ sharp: "latest" }));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pnpm lockfile reachability uses importer and snapshot dependency edges", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		const lock = (edge: string) => `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      leftpad:
        specifier: latest
        version: 1.0.0

packages:

  leftpad@1.0.0:
    resolution: {integrity: x}
  sharp@0.33.0:
    resolution: {integrity: y}

snapshots:

  leftpad@1.0.0:${edge}

  sharp@0.33.0: {}
`;

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock(" {}"));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN109"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN112"), JSON.stringify(unreached.diagnostics));
		assert.equal(route(unreached, "bolo").fit, "feasible");

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock("\n    dependencies:\n      sharp: 0.33.0"));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "bolo").fit, "fallback");
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("yarn lock reachability separates runtime transitive native risk from audit-only packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		const lock = (edge: string) => `# yarn lockfile v1

"leftpad@^1.0.0", "leftpad@^1.1.0":
  version "1.0.0"${edge}

sharp@^0.33.0:
  version "0.33.0"
`;

		writeFileSync(path.join(dir, "yarn.lock"), lock(""));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN109"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN112"), JSON.stringify(unreached.diagnostics));
		assert.equal(route(unreached, "bolo").fit, "feasible");

		writeFileSync(path.join(dir, "yarn.lock"), lock("\n  dependencies:\n    sharp \"^0.33.0\""));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "bolo").fit, "fallback");
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("berry yarn lock reachability uses dependency edges", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "latest" } }));
		writeFileSync(path.join(dir, "yarn.lock"), `__metadata:
  version: 8

"leftpad@npm:^1.0.0":
  version: 1.0.0
  resolution: "leftpad@npm:1.0.0"
  dependencies:
    sharp: "npm:^0.33.0"

"sharp@npm:^0.33.0":
  version: 0.33.0
  resolution: "sharp@npm:0.33.0"
`);
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("berry workspace lock entries keep dependency reachability", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "workspace:*" } }));
		writeFileSync(path.join(dir, "yarn.lock"), `__metadata:
  version: 8

"localpkg@workspace:packages/localpkg":
  version: 0.0.0-use.local
  resolution: "localpkg@workspace:packages/localpkg"
  dependencies:
    sharp: "npm:^0.33.0"

"sharp@npm:^0.33.0":
  version: 0.33.0
  resolution: "sharp@npm:0.33.0"
`);
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("berry workspace packages are runtime roots without root package dependencies", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
		writeFileSync(path.join(dir, "yarn.lock"), `__metadata:
  version: 8

"app@workspace:packages/app":
  version: 0.0.0-use.local
  resolution: "app@workspace:packages/app"
  dependencies:
    leftpad: "npm:^1.0.0"

"leftpad@npm:^1.0.0":
  version: 1.0.0
  resolution: "leftpad@npm:1.0.0"
  dependencies:
    sharp: "npm:^0.33.0"

"sharp@npm:^0.33.0":
  version: 0.33.0
  resolution: "sharp@npm:0.33.0"
`);
		const result = await scanWorkload(dir);
		assert.ok(codes(result).includes("UKSCAN109"), JSON.stringify(result.diagnostics));
		assert.ok(!codes(result).includes("UKSCAN112"), JSON.stringify(result.diagnostics));
		assert.equal(route(result, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("yarn v1 workspace package dependencies are runtime roots", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"], dependencies: { app: "*" } }));
		mkdirSync(path.join(dir, "packages", "app"), { recursive: true });
		writeFileSync(path.join(dir, "packages", "app", "package.json"), JSON.stringify({ name: "app", dependencies: { leftpad: "^1.0.0" }, devDependencies: { esbuild: "latest" } }));
		writeFileSync(path.join(dir, "yarn.lock"), `# yarn lockfile v1

leftpad@^1.0.0:
  version "1.0.0"
  dependencies:
    sharp "^0.33.0"

sharp@^0.33.0:
  version "0.33.0"

canvas@^3.0.0:
  version "3.0.0"

esbuild@latest:
  version "0.25.0"
`);
		const result = await scanWorkload(dir);
		assert.ok(codes(result).includes("UKSCAN109"), JSON.stringify(result.diagnostics));
		assert.ok(codes(result).includes("UKSCAN112"), JSON.stringify(result.diagnostics));
		const audit = result.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN112");
		assert.ok(audit?.message.includes("canvas"), JSON.stringify(result.diagnostics));
		assert.ok(!audit?.message.includes("sharp"), JSON.stringify(result.diagnostics));
		assert.equal(route(result, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("yarn v1 workspace links traverse workspace package dependencies", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: { packages: ["packages/*"] } }));
		mkdirSync(path.join(dir, "packages", "app"), { recursive: true });
		mkdirSync(path.join(dir, "packages", "localpkg"), { recursive: true });
		writeFileSync(path.join(dir, "packages", "app", "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "*" } }));
		writeFileSync(path.join(dir, "packages", "localpkg", "package.json"), JSON.stringify({ name: "localpkg", dependencies: { leftpad: "^1.0.0" } }));
		writeFileSync(path.join(dir, "yarn.lock"), `# yarn lockfile v1

leftpad@^1.0.0:
  version "1.0.0"
  dependencies:
    sharp "^0.33.0"

sharp@^0.33.0:
  version "0.33.0"
`);
		const result = await scanWorkload(dir);
		assert.ok(codes(result).includes("UKSCAN109"), JSON.stringify(result.diagnostics));
		assert.ok(!codes(result).includes("UKSCAN112"), JSON.stringify(result.diagnostics));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pnpm workspace importers are runtime roots without root package dependencies", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", private: true }));
		writeFileSync(path.join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      devtool:
        specifier: latest
        version: 1.0.0

  packages/app:
    dependencies:
      leftpad:
        specifier: latest
        version: 1.0.0

snapshots:

  leftpad@1.0.0:
    dependencies:
      sharp: 0.33.0

  devtool@1.0.0:
    dependencies:
      canvas: 3.0.0

  sharp@0.33.0: {}

  canvas@3.0.0: {}
`);
		const report = await scanWorkload(dir);
		const diagnostic = report.diagnostics.find((item) => item.code === "UKSCAN109");
		assert.ok(diagnostic, JSON.stringify(report.diagnostics));
		assert.match(diagnostic.message, /sharp/);
		assert.doesNotMatch(diagnostic.message, /canvas/);
		assert.match(diagnostic.hint ?? "", /pnpm lock dependency-edge approximation/);
		const audit = report.diagnostics.find((item) => item.code === "UKSCAN112");
		assert.ok(audit, JSON.stringify(report.diagnostics));
		assert.match(audit.message, /canvas/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pnpm workspace importer links reach dependency edges", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "workspace:*" } }));
		const lock = (edge: string) => `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      localpkg:
        specifier: workspace:*
        version: link:packages/localpkg

  packages/localpkg:
    dependencies:
      leftpad:
        specifier: latest
        version: 1.0.0

snapshots:

  leftpad@1.0.0:${edge}

  sharp@0.33.0: {}
`;

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock(" {}"));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN109"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN112"), JSON.stringify(unreached.diagnostics));

		writeFileSync(path.join(dir, "pnpm-lock.yaml"), lock("\n    dependencies:\n      sharp: 0.33.0"));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pnpm nested workspace links resolve relative importers", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "root", dependencies: { app: "workspace:*" } }));
		writeFileSync(path.join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      app:
        specifier: workspace:*
        version: link:packages/app

  packages/app:
    dependencies:
      lib:
        specifier: workspace:*
        version: link:../lib

  packages/lib:
    dependencies:
      sharp:
        specifier: latest
        version: 0.33.0

snapshots:

  sharp@0.33.0: {}
`);
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN109"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN112"), JSON.stringify(reachable.diagnostics));
		assert.match(reachable.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN109")?.hint ?? "", /pnpm lock dependency-edge approximation/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("imprecise pnpm workspace links keep conservative native lockfile evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { localpkg: "workspace:*" } }));
		writeFileSync(path.join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      localpkg:
        specifier: workspace:*
        version: link:packages/localpkg

snapshots:

  sharp@0.33.0: {}
`);
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN109"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN112"), JSON.stringify(report.diagnostics));
		assert.equal(route(report, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("root dependency metadata survives directory scan truncation", async () => {
	const dir = tempdir();
	try {
		mkdirSync(path.join(dir, "aaa"));
		for (let i = 0; i < 10; i++) writeFileSync(path.join(dir, "aaa", `f${i}.txt`), "noise\n");
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "truncated-root", dependencies: { sharp: "latest" } }));
		const report = await scanWorkload(dir, { maxFiles: 3 });
		assert.equal(report.stats.truncated, true);
		assert.ok(report.stats.filesScanned <= 3);
		assert.ok(report.input.forms.includes("node-package"), JSON.stringify(report.input));
		assert.ok(codes(report).includes("UKSCAN102"), JSON.stringify(report.diagnostics));
		assert.ok(codes(report).includes("UKSCAN402"), JSON.stringify(report.diagnostics));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("requirements includes follow bounded runtime and non-runtime graphs", async () => {
	const dir = tempdir();
	try {
		mkdirSync(path.join(dir, "requirements"), { recursive: true });
		writeFileSync(path.join(dir, "requirements.txt"), "-r requirements/base.txt\nfastapi\n");
		writeFileSync(path.join(dir, "requirements", "base.txt"), "numpy\n-r ../requirements/base-extra.txt\n");
		writeFileSync(path.join(dir, "requirements", "base-extra.txt"), "pillow\n-r base.txt\n");
		const runtime = await scanWorkload(dir);
		const runtimeNative = runtime.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN204");
		assert.ok(runtimeNative, JSON.stringify(runtime.diagnostics));
		assert.match(runtimeNative.message, /numpy/);
		assert.match(runtimeNative.message, /pillow/);
		assert.ok(!codes(runtime).includes("UKSCAN213"), JSON.stringify(runtime.diagnostics));

		writeFileSync(path.join(dir, "requirements.txt"), "fastapi\n");
		writeFileSync(path.join(dir, "requirements-dev.txt"), "--requirement requirements/base.txt\npytest\n");
		const auditOnly = await scanWorkload(dir);
		assert.ok(!codes(auditOnly).includes("UKSCAN204"), JSON.stringify(auditOnly.diagnostics));
		const audit = auditOnly.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN213");
		assert.ok(audit, JSON.stringify(auditOnly.diagnostics));
		assert.match(audit.message, /numpy/);
		assert.match(audit.message, /pillow/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pip-tools requirements.in files scan as bounded requirement inputs", async () => {
	const dir = tempdir();
	try {
		mkdirSync(path.join(dir, "requirements"), { recursive: true });
		writeFileSync(path.join(dir, "requirements.in"), "-r requirements/base.in\nfastapi\n");
		writeFileSync(path.join(dir, "requirements", "base.in"), "numpy\n");
		writeFileSync(path.join(dir, "requirements-dev.in"), "pyarrow\npytest\n");
		const report = await scanWorkload(dir);
		const runtimeNative = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN204");
		assert.ok(runtimeNative, JSON.stringify(report.diagnostics));
		assert.match(runtimeNative.message, /numpy/);
		const audit = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN213");
		assert.ok(audit, JSON.stringify(report.diagnostics));
		assert.match(audit.message, /pyarrow/);
		assert.doesNotMatch(audit.message, /numpy/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pdm lock groups separate runtime native risk from audit-only packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pdm.lock"), `# This file is @generated by PDM.

[metadata]
groups = ["default", "dev"]
lock_version = "4.5.1"

[[package]]
name = "fastapi"
version = "0.100.0"
groups = ["default"]
dependencies = [
  "pydantic",
]

[[package]]
name = "pydantic-core"
version = "2.0.0"
groups = ["default"]

[[package]]
name = "numpy"
version = "2.0.0"
groups = [
  "default",
  "dev",
]

[[package]]
name = "orjson"
version = "3.0.0"
groups = ["dev"]
`);
		const report = await scanWorkload(dir);
		const reachable = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN208");
		const unreached = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN212");
		assert.ok(reachable, JSON.stringify(report.diagnostics));
		assert.ok(unreached, JSON.stringify(report.diagnostics));
		assert.match(reachable.message, /pydantic-core/);
		assert.match(reachable.message, /numpy/);
		assert.doesNotMatch(reachable.message, /orjson/);
		assert.match(unreached.message, /^pdm lock/);
		assert.match(unreached.message, /orjson/);
		assert.match(reachable.hint ?? "", /group reachability approximation/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pdm locks without group metadata stay conservative exact-token evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pdm.lock"), `[[package]]
name = "orjson"
version = "3.0.0"
`);
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN208"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN212"), JSON.stringify(report.diagnostics));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("non-runtime requirements files keep native packages out of runtime risk", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "fastapi\n");
		writeFileSync(path.join(dir, "requirements-dev.txt"), "numpy\npytest\n");
		writeFileSync(path.join(dir, "requirements-test.txt"), "pyarrow\n");
		const report = await scanWorkload(dir);
		assert.ok(!codes(report).includes("UKSCAN204"), JSON.stringify(report.diagnostics));
		const audit = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN213");
		assert.ok(audit, JSON.stringify(report.diagnostics));
		assert.match(audit.message, /numpy/);
		assert.match(audit.message, /pyarrow/);
		assert.match(audit.hint ?? "", /filename classification is bounded/);

		writeFileSync(path.join(dir, "requirements-prod.txt"), "numpy\n");
		writeFileSync(path.join(dir, "requirements-dev.txt"), "numpy\npyarrow\n");
		const runtimeOverlap = await scanWorkload(dir);
		assert.ok(codes(runtimeOverlap).includes("UKSCAN204"), JSON.stringify(runtimeOverlap.diagnostics));
		const overlapAudit = runtimeOverlap.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN213");
		assert.ok(overlapAudit, JSON.stringify(runtimeOverlap.diagnostics));
		assert.doesNotMatch(overlapAudit.message, /numpy/);
		assert.match(overlapAudit.message, /pyarrow/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("uv lock reachability separates runtime transitive native risk from audit-only packages", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pyproject.toml"), `[project]
name = "app"
version = "0.1.0"
dependencies = ["leftpad"]
`);
		const lock = (edge: string) => `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "leftpad" },
]

[[package]]
name = "leftpad"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }${edge}

[[package]]
name = "orjson"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
`;

		writeFileSync(path.join(dir, "uv.lock"), lock(""));
		const unreached = await scanWorkload(dir);
		assert.ok(!codes(unreached).includes("UKSCAN208"), JSON.stringify(unreached.diagnostics));
		assert.ok(codes(unreached).includes("UKSCAN212"), JSON.stringify(unreached.diagnostics));
		assert.equal(route(unreached, "remote-native").fit, "fallback");

		writeFileSync(path.join(dir, "uv.lock"), lock("\ndependencies = [\n    { name = \"orjson\" },\n]"));
		const reachable = await scanWorkload(dir);
		assert.ok(codes(reachable).includes("UKSCAN208"), JSON.stringify(reachable.diagnostics));
		assert.ok(!codes(reachable).includes("UKSCAN212"), JSON.stringify(reachable.diagnostics));
		assert.equal(route(reachable, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("poetry lock reachability uses Poetry runtime dependency roots", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pyproject.toml"), `[tool.poetry]
name = "app"

[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.100"

[tool.poetry.group.dev.dependencies]
pytest = "^8"
`);
		writeFileSync(path.join(dir, "poetry.lock"), `[[package]]
name = "fastapi"
version = "0.100.0"
optional = false
python-versions = ">=3.8"
groups = ["main"]

[package.dependencies]
pydantic = ">=2"

[[package]]
name = "pydantic"
version = "2.0.0"
optional = false
python-versions = ">=3.8"
groups = ["main"]

[package.dependencies]
pydantic-core = {version = "2.0.0", markers = "python_version >= '3.8'"}

[[package]]
name = "pydantic-core"
version = "2.0.0"
optional = false
python-versions = ">=3.8"
groups = ["main"]

[[package]]
name = "pytest"
version = "8.0.0"
optional = false
python-versions = ">=3.8"
groups = ["dev"]

[package.dependencies]
orjson = ">=3"

[[package]]
name = "orjson"
version = "3.0.0"
optional = false
python-versions = ">=3.8"
groups = ["dev"]
`);
		const report = await scanWorkload(dir);
		const reachable = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN208");
		const unreached = report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN212");
		assert.ok(reachable, JSON.stringify(report.diagnostics));
		assert.ok(unreached, JSON.stringify(report.diagnostics));
		assert.match(reachable.message, /pydantic-core/);
		assert.doesNotMatch(reachable.message, /orjson/);
		assert.match(unreached.message, /orjson/);
		assert.match(unreached.message, /^poetry lock/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("poetry lock reachability accepts PEP 621 runtime dependencies", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pyproject.toml"), `[project]
name = "app"
dependencies = [
  "fastapi>=0.100",
]
`);
		writeFileSync(path.join(dir, "poetry.lock"), `[[package]]
name = "fastapi"
version = "0.100.0"
optional = false
python-versions = ">=3.8"
groups = ["main"]

[package.dependencies]
cryptography = ">=42"

[[package]]
name = "cryptography"
version = "42.0.0"
optional = false
python-versions = ">=3.8"
groups = ["main"]
`);
		const report = await scanWorkload(dir);
		const diagnostic = report.diagnostics.find((item) => item.code === "UKSCAN208");
		assert.ok(diagnostic, JSON.stringify(report.diagnostics));
		assert.match(diagnostic.message, /cryptography/);
		assert.match(diagnostic.hint ?? "", /poetry lock dependency-edge approximation/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("FastAPI and Pydantic do not become a false pyscriptc native-compile promise", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "fastapi\npydantic\nuvicorn\n");
		writeFileSync(path.join(dir, "main.py"), "from fastapi import FastAPI\nfrom pydantic import BaseModel\n\nclass Item(BaseModel):\n    name: str\n\ndef read_root() -> dict[str, str]:\n    return {'ok': 'yes'}\n");
		const report = await scanWorkload(dir);
		assert.ok(report.input.forms.includes("python-project"));
		assert.equal(route(report, "pyscriptc").fit, "fallback");
		assert.equal(route(report, "remote-native").fit, "recommended");
		assert.equal(route(report, "unkernel").fit, "feasible");
		assert.ok(codes(report).includes("UKSCAN202"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("simple typed FastAPI routes and BaseModel-shaped models are migration-codegen evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "fastapi\npydantic<2\n");
		writeFileSync(path.join(dir, "main.py"), "from fastapi import FastAPI\nfrom pydantic import BaseModel\n\napp = FastAPI()\n\nclass Item(BaseModel):\n    name: str\n    count: int\n\n@app.get('/items')\nasync def read_items() -> Item:\n    return Item(name='x', count=1)\n");
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN209"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN210"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN211"), JSON.stringify(report.diagnostics));
		const migration = report.diagnostics.find((d) => d.code === "UKSCAN209");
		assert.match(migration?.message ?? "", /typed route declarations/);
		assert.match(migration?.message ?? "", /typed BaseModel-shaped models/);
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN202")?.hint ?? "", /even pydantic v1 remains dynamic Python/);
		assert.doesNotMatch(report.diagnostics.find((d) => d.code === "UKSCAN202")?.hint ?? "", /pydantic v2 uses native pydantic-core/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("FastAPI runtime machinery and Pydantic dynamic validation stay explicit migration-review evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "fastapi\npydantic>=2\n");
		writeFileSync(path.join(dir, "basic.py"), "from fastapi import FastAPI\n\napp = FastAPI()\n");
		writeFileSync(path.join(dir, "main.py"), "from fastapi import Depends, FastAPI, WebSocket\nfrom pydantic import BaseModel, TypeAdapter, field_validator\n\napp = FastAPI()\n\ndef dep():\n    return 1\n\nclass Item(BaseModel):\n    name: str\n\n    @field_validator('name')\n    @classmethod\n    def check_name(cls, value):\n        return value\n\nadapter = TypeAdapter(Item)\n\n@app.websocket('/ws')\nasync def ws(socket: WebSocket, value=Depends(dep)):\n    pass\n");
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN210"), JSON.stringify(report.diagnostics));
		assert.ok(codes(report).includes("UKSCAN211"), JSON.stringify(report.diagnostics));
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN210")?.message ?? "", /dependency injection/);
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN210")?.message ?? "", /websockets/);
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN211")?.message ?? "", /custom validators/);
		assert.match(report.diagnostics.find((d) => d.code === "UKSCAN211")?.message ?? "", /dynamic model construction/);
		assert.match(route(report, "pyscriptc").reasons.join(" "), /migration-codegen evidence/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("framework-shaped names outside FastAPI/Pydantic imports do not become migration feature evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "uvicorn\n");
		writeFileSync(path.join(dir, "events.py"), "class WebSocket:\n    pass\n\nclass TypeAdapter:\n    pass\n\nclass Middleware:\n    pass\n");
		const report = await scanWorkload(dir);
		assert.ok(!codes(report).includes("UKSCAN209"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN210"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN211"), JSON.stringify(report.diagnostics));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Python lockfile pydantic-core evidence upgrades unknown Pydantic evidence conservatively", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "pydantic\n");
		writeFileSync(path.join(dir, "uv.lock"), '[[package]]\nname = "pydantic"\n\n[[package]]\nname = "pydantic-core"\n');
		writeFileSync(path.join(dir, "models.py"), "from pydantic import BaseModel\n");
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN206"), JSON.stringify(report.diagnostics));
		assert.ok(codes(report).includes("UKSCAN208"), JSON.stringify(report.diagnostics));
		assert.equal(route(report, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Pydantic v2 constraints produce native-core evidence without promising compiler migration", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "requirements.txt"), "pydantic>=2\n");
		writeFileSync(path.join(dir, "models.py"), "from pydantic import BaseModel\n\nclass Item(BaseModel):\n    name: str\n");
		const report = await scanWorkload(dir);
		assert.ok(codes(report).includes("UKSCAN206"), JSON.stringify(report.diagnostics));
		assert.equal(route(report, "pyscriptc").fit, "fallback");
		assert.equal(route(report, "remote-native").fit, "recommended");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Pydantic v1 and open lower bounds stay distinct instead of becoming v2 evidence", async () => {
	const v1Dir = tempdir();
	const openDir = tempdir();
	try {
		writeFileSync(path.join(v1Dir, "requirements.txt"), "pydantic<2\n");
		writeFileSync(path.join(v1Dir, "models.py"), "from pydantic import BaseModel\n");
		const v1Report = await scanWorkload(v1Dir);
		assert.ok(codes(v1Report).includes("UKSCAN207"), JSON.stringify(v1Report.diagnostics));
		assert.ok(!codes(v1Report).includes("UKSCAN206"));

		writeFileSync(path.join(openDir, "requirements.txt"), "pydantic>=1\n");
		writeFileSync(path.join(openDir, "models.py"), "from pydantic import BaseModel\n");
		const openReport = await scanWorkload(openDir);
		assert.ok(!codes(openReport).includes("UKSCAN206"), JSON.stringify(openReport.diagnostics));
		assert.ok(!codes(openReport).includes("UKSCAN207"));
	} finally {
		rmSync(v1Dir, { recursive: true, force: true });
		rmSync(openDir, { recursive: true, force: true });
	}
});

test("pyproject project metadata is not mistaken for a dependency", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "pydantic"\nversion = "0.1.0"\ndependencies = []\n`);
		const report = await scanWorkload(dir);
		assert.ok(!codes(report).includes("UKSCAN202"), JSON.stringify(report.diagnostics));
		assert.ok(!codes(report).includes("UKSCAN206"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a direct Dockerfile input counts its bytes once", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "Dockerfile");
		const text = "FROM --platform=linux/arm64 alpine:3.21\nRUN echo ok\n";
		writeFileSync(file, text);
		const report = await scanWorkload(file);
		assert.equal(report.target.architecture, "aarch64");
		assert.equal(report.stats.bytesScanned, Buffer.byteLength(text));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("an explicit linux/arm64 Dockerfile routes toward unkernel with architecture evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "Dockerfile"), "FROM --platform=linux/arm64 alpine:3.21\nRUN echo ok\n");
		const report = await scanWorkload(dir);
		assert.equal(report.target.architecture, "aarch64");
		assert.equal(route(report, "unkernel").fit, "recommended");
		assert.ok(codes(report).includes("UKSCAN301"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

function tarEntry(name: string, data: Buffer): Buffer {
	const header = Buffer.alloc(512);
	header.write(name, 0, "utf8");
	header.write(data.byteLength.toString(8).padStart(11, "0"), 124, "ascii");
	header[156] = 48;
	header.write("ustar", 257, "ascii");
	const pad = Buffer.alloc((512 - data.byteLength % 512) % 512);
	return Buffer.concat([header, data, pad]);
}

test("a docker image archive exposes config architecture and privacy-preserving execution metadata", async () => {
	const dir = tempdir();
	try {
		const config = Buffer.from(JSON.stringify({
			architecture: "amd64",
			os: "linux",
			config: {
				Entrypoint: ["/server", "--secret=supersecret"],
				Cmd: ["--port", "8080"],
				WorkingDir: "/app",
				Env: ["PATH=/usr/bin", "SECRET_TOKEN=supersecret"],
				ExposedPorts: { "8080/tcp": {}, "53/udp": {} },
			},
		}));
		const manifest = Buffer.from(JSON.stringify([{ Config: "config.json", RepoTags: ["example/private:latest"], Layers: [] }]));
		const tar = Buffer.concat([
			tarEntry("manifest.json", manifest),
			tarEntry("config.json", config),
			Buffer.alloc(1024),
		]);
		const file = path.join(dir, "image.tar");
		writeFileSync(file, tar);
		const report = await scanWorkload(file);
		assert.equal(report.target.format, "container-archive");
		assert.equal(report.target.architecture, "x86_64");
		assert.equal(route(report, "remote-native").fit, "recommended");
		for (const code of ["UKSCAN304", "UKSCAN305", "UKSCAN306", "UKSCAN307"]) assert.ok(codes(report).includes(code), `missing ${code}`);
		assert.ok(report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN305")?.message.includes("SECRET_TOKEN"));
		assert.deepEqual(report.container, {
			sourceFormat: "docker-archive",
			os: "linux",
			architecture: "x86_64",
			entrypointCount: 2,
			cmdCount: 2,
			workingDir: true,
			envKeys: ["PATH", "SECRET_TOKEN"],
			exposedPorts: ["53/udp", "8080/tcp"],
			references: ["example/private:latest"],
		});
		assert.ok(!JSON.stringify(report).includes("supersecret"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a container archive without command evidence asks for an explicit command", async () => {
	const dir = tempdir();
	try {
		const config = Buffer.from(JSON.stringify({ architecture: "arm64", os: "linux", config: {} }));
		const manifest = Buffer.from(JSON.stringify([{ Config: "config.json", RepoTags: ["base:latest"], Layers: [] }]));
		const file = path.join(dir, "image.tar");
		writeFileSync(file, Buffer.concat([tarEntry("manifest.json", manifest), tarEntry("config.json", config), Buffer.alloc(1024)]));
		const report = await scanWorkload(file);
		const diagnostic = report.diagnostics.find((entry) => entry.code === "UKSCAN304");
		assert.equal(diagnostic?.severity, "warning");
		assert.match(diagnostic?.message ?? "", /no entrypoint or cmd/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});



test("a gzipped OCI image archive follows index, manifest and config digests", async () => {
	const dir = tempdir();
	try {
		const config = Buffer.from(JSON.stringify({ architecture: "arm64", os: "linux" }));
		const manifest = Buffer.from(JSON.stringify({ config: { digest: "sha256:cccc" } }));
		const index = Buffer.from(JSON.stringify({ manifests: [{ digest: "sha256:mmmm", annotations: { "org.opencontainers.image.ref.name": "example/oci:latest" } }] }));
		const tar = Buffer.concat([
			tarEntry("oci-layout", Buffer.from(JSON.stringify({ imageLayoutVersion: "1.0.0" }))),
			tarEntry("index.json", index),
			tarEntry("blobs/sha256/mmmm", manifest),
			tarEntry("blobs/sha256/cccc", config),
			Buffer.alloc(1024),
		]);
		const file = path.join(dir, "image.tar.gz");
		writeFileSync(file, gzipSync(tar));
		const report = await scanWorkload(file);
		assert.equal(report.target.format, "container-archive");
		assert.equal(report.target.architecture, "aarch64");
		assert.equal(route(report, "unkernel").fit, "recommended");
		assert.ok(report.diagnostics.find((diagnostic) => diagnostic.code === "UKSCAN307")?.message.includes("example/oci:latest"));
		assert.equal(report.container?.sourceFormat, "oci-archive");
		assert.equal(report.container?.entrypointCount, 0);
		assert.equal(report.container?.cmdCount, 0);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});


test("an ordinary tar archive is not misclassified as a container image", async () => {
	const dir = tempdir();
	try {
		const file = path.join(dir, "files.tar");
		writeFileSync(file, Buffer.concat([tarEntry("hello.txt", Buffer.from("hello\n")), Buffer.alloc(1024)]));
		const report = await scanWorkload(file);
		assert.ok(!report.input.forms.includes("container-archive"));
		assert.ok(report.input.forms.includes("unknown"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pyproject dependency arrays and existing scriptc evidence are recognized", async () => {
	const nodeDir = path.join(tempdir(), "node");
	const pyDir = path.join(tempdir(), "py");
	try {
		mkdirSync(nodeDir, { recursive: true });
		writeFileSync(path.join(nodeDir, "package.json"), JSON.stringify({ name: "compiled", devDependencies: { scriptc: "latest" }, scripts: { check: "scriptc coverage" } }));
		writeFileSync(path.join(nodeDir, "index.ts"), "export const answer: number = 42;\n");
		const nodeReport = await scanWorkload(nodeDir);
		assert.equal(route(nodeReport, "scriptc").fit, "recommended");

		mkdirSync(pyDir, { recursive: true });
		writeFileSync(path.join(pyDir, "pyproject.toml"), `[project]\nname = "api"\nversion = "0.1.0"\ndependencies = [\n  "fastapi>=0.100",\n  "pydantic>=2",\n]\n`);
		writeFileSync(path.join(pyDir, "app.py"), "from fastapi import FastAPI\n");
		const pyReport = await scanWorkload(pyDir);
		assert.ok(codes(pyReport).includes("UKSCAN202"), JSON.stringify(pyReport.diagnostics));
		assert.equal(route(pyReport, "pyscriptc").fit, "fallback");
	} finally {
		rmSync(path.dirname(nodeDir), { recursive: true, force: true });
		rmSync(path.dirname(pyDir), { recursive: true, force: true });
	}
});

test("nested typed Python in a Node workspace is not runtime pyscriptc evidence without project metadata", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "node-workspace", private: true }));
		mkdirSync(path.join(dir, "tools"), { recursive: true });
		writeFileSync(path.join(dir, "tools", "build.py"), "def render(name: str) -> str:\n    return name\n");
		const report = await scanWorkload(dir);
		assert.ok(report.input.forms.includes("python-source"));
		assert.ok(!report.input.forms.includes("python-project"));
		assert.equal(route(report, "pyscriptc").fit, "fallback");
		assert.match(route(report, "pyscriptc").reasons.join(" "), /scan the Python service directory directly/);
		const evidence = report.diagnostics.find((item) => item.code === "UKSCAN201");
		assert.match(evidence?.message ?? "", /without project metadata or a root entrypoint/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("root typed Python entrypoints remain pyscriptc workload evidence", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "hybrid-workspace", private: true }));
		writeFileSync(path.join(dir, "worker.py"), "def render(name: str) -> str:\n    return name\n");
		const report = await scanWorkload(dir);
		assert.ok(report.input.forms.includes("python-project"));
		assert.ok(!report.input.forms.includes("python-source"));
		assert.equal(route(report, "pyscriptc").fit, "feasible");
		const evidence = report.diagnostics.find((item) => item.code === "UKSCAN201");
		assert.match(evidence?.message ?? "", /with project metadata or a root entrypoint/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("unrecognized input is honest rather than routed as compatible", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "README"), "plain text\n");
		const report = await scanWorkload(dir);
		assert.ok(report.input.forms.includes("unknown"));
		assert.equal(route(report, "unkernel").fit, "fallback");
		assert.ok(codes(report).includes("UKSCAN401"));
		assert.match(scanReportMarkdown(report), /## Routes/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("the CLI emits schema-versioned JSON, markdown and strict failures", async () => {
	const dir = tempdir();
	try {
		writeFileSync(path.join(dir, "package.json"), "{");
		const json = spawnSync(process.execPath, ["js/cli.ts", "scan", dir], { encoding: "utf8" });
		assert.equal(json.status, 0, json.stderr);
		const parsed = JSON.parse(json.stdout) as ScanReport;
		assert.equal(parsed.schemaVersion, 1);
		assert.equal(parsed.diagnostics[0]?.severity, "blocker");
		const strict = spawnSync(process.execPath, ["js/cli.ts", "scan", "--strict", dir], { encoding: "utf8" });
		assert.equal(strict.status, 1);
		const markdown = spawnSync(process.execPath, ["js/cli.ts", "scan", "--markdown", dir], { encoding: "utf8" });
		assert.equal(markdown.status, 0);
		assert.match(markdown.stdout, /unkernel migration scan/);
		mkdirSync(path.join(dir, "aaa"));
		writeFileSync(path.join(dir, "aaa", "noise.txt"), "noise\n");
		const bounded = spawnSync(process.execPath, ["js/cli.ts", "scan", "--max-files", "1", "--max-bytes", "64", dir], { encoding: "utf8" });
		assert.equal(bounded.status, 0, bounded.stderr);
		const boundedReport = JSON.parse(bounded.stdout) as ScanReport;
		assert.equal(boundedReport.stats.filesScanned, 1);
		assert.equal(boundedReport.stats.truncated, true);
		assert.ok(boundedReport.diagnostics.some((diagnostic) => diagnostic.code === "UKSCAN402"));
		const invalidLimit = spawnSync(process.execPath, ["js/cli.ts", "scan", "--max-files", "many", dir], { encoding: "utf8" });
		assert.equal(invalidLimit.status, 2);
		assert.match(invalidLimit.stderr, /positive integer/);
		const missing = spawnSync(process.execPath, ["js/cli.ts", "scan", path.join(dir, "missing")], { encoding: "utf8" });
		assert.equal(missing.status, 2);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
