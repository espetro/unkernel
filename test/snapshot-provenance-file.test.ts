// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node snapshot-provenance file helpers: manifest write/read strictness and
// verified streaming restore with the manifest's digest, without a kernel.
//
//   node --test test/snapshot-provenance-file.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { createReadStream, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { decodeSnapshotParts, encodeSnapshot, snapshotDigest, validSnapshotDigest, type KernelSnapshot } from "../js/core/snapshot.ts";
import { snapshotProvenanceMismatch } from "../js/core/snapshot-provenance.ts";
import { readSnapshotProvenance, snapshotProvenancePath, writeSnapshotProvenance } from "../js/node/snapshot-provenance.ts";

const CHUNK = 65536;

function fixture(): KernelSnapshot {
	const memory = new Uint8Array(2 * CHUNK);
	memory[17] = 40;
	memory[CHUNK + 31] = 41;
	return {
		version: 1,
		fingerprint: "test-kernel",
		cpus: 1,
		memory64: false,
		memory,
		freeBytes: 0,
		monotonicMs: 1234,
		consoleSize: (24 << 16) | 80,
		input: new TextEncoder().encode("in\r"),
		disks: [],
		devices: {},
	};
}

test("write and read FILE.kwprov, then verify a streamed restore", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-prov-"));
	try {
		const snap = fixture();
		const file = path.join(dir, "machine.kwsnap");
		writeFileSync(file, encodeSnapshot(snap));
		const written = await writeSnapshotProvenance(file, snap);
		assert.equal(written.path, snapshotProvenancePath(file));
		assert.equal(written.digest, await snapshotDigest(snap));
		assert.ok(validSnapshotDigest(written.digest));
		assert.equal(written.provenance.memoryBytes, snap.memory.byteLength);

		const provenance = readSnapshotProvenance(written.path);
		assert.deepEqual(provenance, written.provenance);
		const restored = await decodeSnapshotParts(createReadStream(file, { highWaterMark: 8191 }), { digest: provenance.digest });
		assert.equal(snapshotProvenanceMismatch(restored, provenance), null);
		assert.deepEqual(restored.memory, snap.memory);

		const raw = JSON.parse(readFileSync(written.path, "utf8")) as Record<string, unknown>;
		raw.unexpected = true;
		writeFileSync(written.path, JSON.stringify(raw));
		assert.throws(() => readSnapshotProvenance(written.path), /unknown field/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a manifest digest rejects a tampered snapshot stream", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-prov-"));
	try {
		const snap = fixture();
		const file = path.join(dir, "machine.kwsnap");
		const bytes = encodeSnapshot(snap);
		writeFileSync(file, bytes);
		const written = await writeSnapshotProvenance(file, snap);
		const tampered = bytes.slice();
		tampered[tampered.length - 100]! ^= 1;
		writeFileSync(file, tampered);
		await assert.rejects(decodeSnapshotParts(createReadStream(file), { digest: written.digest }), /digest mismatch/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("the CLI checks --restore-digest before booting the kernel", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-prov-cli-"));
	try {
		const snap = fixture();
		const file = path.join(dir, "machine.kwsnap");
		writeFileSync(file, encodeSnapshot(snap));
		const cli = fileURLToPath(new URL("../js/cli.ts", import.meta.url));
		const bad = `sha256:${"0".repeat(64)}`;
		await writeSnapshotProvenance(file, snap);
		const badRun = spawnSync(process.execPath, [cli, "--kernel", path.join(dir, "missing.wasm"), "--distro", "none", "--restore", file, "--restore-digest", bad], { encoding: "utf8" });
		assert.equal(badRun.status, 1);
		assert.match(badRun.stderr, /digest mismatch/);
		assert.doesNotMatch(badRun.stderr, /missing\.wasm/);

		const goodRun = spawnSync(process.execPath, [cli, "--kernel", path.join(dir, "missing.wasm"), "--distro", "none", "--restore", file, "--restore-provenance", `${file}.kwprov`], { encoding: "utf8" });
		assert.equal(goodRun.status, 1);
		assert.doesNotMatch(goodRun.stderr, /cannot load the snapshot/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

