// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Snapshot structural digests and provenance manifests: verification binds
// the header, input, memory chunk indexes and bytes, and fork disk overlays;
// manifests are strict trusted-input metadata.
//
//   node --test test/snapshot-provenance.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import {
	SNAPSHOT_DIGEST_ALGORITHM,
	SNAPSHOT_PROVENANCE_SCHEMA_VERSION,
	SnapshotIntegrityError,
	createSnapshotProvenance,
	decodeSnapshotParts,
	decodeSnapshotVerified,
	encodeSnapshot,
	snapshotDigest,
	snapshotProvenanceMismatch,
	validateSnapshotProvenance,
	type KernelSnapshot,
} from "../js/core/index.ts";

const CHUNK = 65536;

function fixture(chunks = [0, 2]): KernelSnapshot {
	const memory = new Uint8Array(4 * CHUNK);
	for (const c of chunks) memory[c * CHUNK + 17] = 40 + c;
	return {
		version: 1,
		fingerprint: "test-kernel",
		cpus: 1,
		memory64: false,
		memory,
		freeBytes: CHUNK,
		monotonicMs: 1234,
		consoleSize: (24 << 16) | 80,
		input: new TextEncoder().encode("input\r"),
		disks: [{ name: "disk", identity: "disk-id", gen: 3 }],
		devices: { network: { mac: [1, 2, 3, 4, 5, 6] } },
	};
}

function split(bytes: Uint8Array, sizes: number[]): Uint8Array[] {
	const out: Uint8Array[] = [];
	let at = 0, i = 0;
	while (at < bytes.length) {
		const n = sizes[i++ % sizes.length]!;
		out.push(bytes.subarray(at, Math.min(bytes.length, at + n)));
		at += n;
	}
	return out;
}

function headerRange(bytes: Uint8Array): { at: number; bytes: number; header: Record<string, unknown>; inputBytes: number; chunks: number } {
	const magic = "KWSNAP1\n".length;
	const hlen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(magic, true);
	const at = magic + 4;
	const header = JSON.parse(new TextDecoder().decode(bytes.subarray(at, at + hlen))) as Record<string, unknown>;
	return { at, bytes: hlen, header, inputBytes: header.inputBytes as number, chunks: header.chunks as number };
}

function firstChunkContentOffset(bytes: Uint8Array): number {
	const h = headerRange(bytes);
	return h.at + h.bytes + h.inputBytes + 4;
}

test("a fork disk overlay is bound into streaming and contiguous verification", async () => {
	const snap = fixture();
	const block = new Uint8Array(4096);
	block[13] = 99;
	snap.disks = [{ ...snap.disks[0]!, overlay: new Map([[3, block]]) }];
	const digest = await snapshotDigest(snap);
	const bytes = encodeSnapshot(snap);
	const streamed = await decodeSnapshotParts(split(bytes, [1, 23, 4093, 8191]), { digest });
	assert.deepEqual(streamed.disks[0]?.overlay?.get(3), block);
	const contiguous = await decodeSnapshotVerified(bytes, { digest });
	assert.deepEqual(contiguous.disks[0]?.overlay?.get(3), block);
	const bad = bytes.slice();
	bad[bad.length - 1]! ^= 1;
	await assert.rejects(decodeSnapshotParts([bad], { digest }), SnapshotIntegrityError);
	await assert.rejects(decodeSnapshotVerified(bad, { digest }), SnapshotIntegrityError);
});

test("a snapshot digest verifies through streaming and contiguous restore", async () => {
	const snap = fixture();
	const digest = await snapshotDigest(snap);
	assert.match(digest, /^sha256:[0-9a-f]{64}$/);
	const bytes = encodeSnapshot(snap);
	const streamed = await decodeSnapshotParts(split(bytes, [1, 7, 4096, CHUNK + 3]), { digest });
	assert.deepEqual(streamed.memory, snap.memory);
	const contiguous = await decodeSnapshotVerified(bytes, { digest });
	assert.deepEqual(contiguous.input, snap.input);
});

test("verification rejects memory, input, header and chunk-index tampering", async () => {
	const snap = fixture();
	const digest = await snapshotDigest(snap);
	const bytes = encodeSnapshot(snap);
	for (const [name, tamper] of [
		["memory", (b: Uint8Array) => { b[firstChunkContentOffset(b)]! ^= 1; }],
		["input", (b: Uint8Array) => { const h = headerRange(b); b[h.at + h.bytes]! ^= 1; }],
		["chunk index", (b: Uint8Array) => { const h = headerRange(b); const at = h.at + h.bytes + h.inputBytes; new DataView(b.buffer, b.byteOffset, b.byteLength).setUint32(at, 1, true); }],
	] as const) {
		const badBytes = bytes.slice();
		tamper(badBytes);
		await assert.rejects(decodeSnapshotParts([badBytes], { digest }), (err) => err instanceof SnapshotIntegrityError, name);
	}
	const needle = new TextEncoder().encode("test-kernel");
	let fingerprintAt = -1;
	for (let i = 0; i + needle.length <= bytes.length; i++) {
		if (needle.every((byte, j) => bytes[i + j] === byte)) {
			fingerprintAt = i;
			break;
		}
	}
	assert.notEqual(fingerprintAt, -1);
	const badHeader = bytes.slice();
	badHeader[fingerprintAt] = 98; // test-kernel -> best-kernel, valid JSON with the same length
	await assert.rejects(decodeSnapshotVerified(badHeader, { digest }), SnapshotIntegrityError);
});

test("an untampered stream without a trusted digest keeps compatibility behavior", async () => {
	const bytes = encodeSnapshot(fixture());
	const snap = await decodeSnapshotParts([bytes]);
	assert.equal(snap.fingerprint, "test-kernel");
});

test("malformed digests are rejected before verification", async () => {
	const bytes = encodeSnapshot(fixture());
	await assert.rejects(decodeSnapshotParts([bytes], { digest: "sha256:abc" }), /invalid unkernel snapshot digest/);
	await assert.rejects(decodeSnapshotVerified(bytes, { digest: "sha256:ABC" }), /invalid unkernel snapshot digest/);
});

test("provenance manifests round trip and compare snapshot metadata", async () => {
	const snap = fixture();
	const digest = await snapshotDigest(snap);
	const provenance = createSnapshotProvenance(snap, digest, { createdAt: "2026-12-08T00:00:00.000Z", producer: "test" });
	assert.equal(provenance.schemaVersion, SNAPSHOT_PROVENANCE_SCHEMA_VERSION);
	assert.equal(provenance.algorithm, SNAPSHOT_DIGEST_ALGORITHM);
	assert.deepEqual(validateSnapshotProvenance(JSON.parse(JSON.stringify(provenance))), provenance);
	assert.equal(snapshotProvenanceMismatch(snap, provenance), null);
	const other = { ...snap, fingerprint: "other-kernel" };
	assert.match(snapshotProvenanceMismatch(other, provenance)!, /fingerprint/);
});

test("provenance validation rejects unknown, malformed and unsupported fields", async () => {
	const provenance = createSnapshotProvenance(fixture(), await snapshotDigest(fixture()), { createdAt: "2026-12-08T00:00:00.000Z" });
	for (const [name, edit] of [
		["unknown", (o: Record<string, unknown>) => { o.extra = true; }],
		["algorithm", (o: Record<string, unknown>) => { o.algorithm = "sha256-file"; }],
		["digest", (o: Record<string, unknown>) => { o.digest = "sha256:abc"; }],
		["cpus", (o: Record<string, unknown>) => { o.cpus = 0; }],
		["memoryBytes", (o: Record<string, unknown>) => { o.memoryBytes = 4096; }],
		["createdAt", (o: Record<string, unknown>) => { o.createdAt = "not a date"; }],
		["producer", (o: Record<string, unknown>) => { o.producer = ""; }],
	] as const) {
		const bad = JSON.parse(JSON.stringify(provenance)) as Record<string, unknown>;
		edit(bad);
		assert.throws(() => validateSnapshotProvenance(bad), /invalid unkernel snapshot provenance/, name);
	}
});
