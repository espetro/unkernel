// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Streaming snapshot encoding/decoding: byte compatibility with the
// contiguous format, arbitrary input part boundaries, and strict rejection.
//
//   node --test test/snapshot-stream.test.ts
import test from "node:test";
import { createReadStream, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { decodeSnapshot, decodeSnapshotParts, encodeSnapshot, encodeSnapshotParts, type KernelSnapshot } from "../js/core/snapshot.ts";

const CHUNK = 65536;

function fixture({ input = new TextEncoder().encode("in\r"), chunks = [0, 2] as number[] } = {}): KernelSnapshot {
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
		input,
		disks: [{ name: "disk", identity: "disk-id", gen: 3 }],
		devices: { network: { mac: [1, 2, 3, 4, 5, 6] } },
	};
}

function concat(parts: Iterable<Uint8Array>): Uint8Array {
	const list = [...parts];
	const out = new Uint8Array(list.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of list) {
		out.set(p, at);
		at += p.length;
	}
	return out;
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

async function* asyncParts(parts: Uint8Array[]): AsyncGenerator<Uint8Array> {
	for (const part of parts) {
		await Promise.resolve();
		yield part;
	}
}

function assertRoundTrip(want: KernelSnapshot, got: KernelSnapshot): void {
	assert.equal(got.fingerprint, want.fingerprint);
	assert.equal(got.cpus, want.cpus);
	assert.equal(got.memory64, want.memory64);
	assert.equal(got.freeBytes, want.freeBytes);
	assert.equal(got.monotonicMs, want.monotonicMs);
	assert.equal(got.consoleSize, want.consoleSize);
	assert.deepEqual(got.input, want.input);
	assert.deepEqual(got.disks, want.disks);
	assert.deepEqual(got.devices, want.devices);
	assert.deepEqual(got.memory, want.memory);
}

function chunkIndexOffsets(bytes: Uint8Array): number[] {
	const magic = "KWSNAP1\n".length;
	const hlen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(magic, true);
	const h = JSON.parse(new TextDecoder().decode(bytes.subarray(magic + 4, magic + 4 + hlen))) as { inputBytes: number; chunks: number };
	let p = magic + 4 + hlen + h.inputBytes;
	const out: number[] = [];
	for (let i = 0; i < h.chunks; i++) {
		out.push(p);
		p += 4 + CHUNK;
	}
	return out;
}

test("streaming encoding is byte-identical to contiguous encoding and decodes through irregular sync parts", async () => {
	const snap = fixture();
	const contiguous = encodeSnapshot(snap);
	const streamed = concat(encodeSnapshotParts(snap));
	assert.deepEqual(streamed, contiguous);
	const got = await decodeSnapshotParts(split(contiguous, [1, 7, 4096, CHUNK + 3, 13]));
	assertRoundTrip(snap, got);
	assert.equal(got.memory[CHUNK + 17], 0, "zero chunks stay zero");
});


test("streaming decoding handles a whole encoding as one-byte parts", async () => {
	const snap = fixture();
	const bytes = encodeSnapshot(snap);
	const got = await decodeSnapshotParts(split(bytes, [1]));
	assertRoundTrip(snap, got);
});

test("streaming decoding accepts async parts and empty input", async () => {
	const snap = fixture({ input: new Uint8Array(0) });
	const contiguous = encodeSnapshot(snap);
	const got = await decodeSnapshotParts(asyncParts(split(contiguous, [2, 8192, 31])));
	assertRoundTrip(snap, got);
});

test("fork disk overlays stream after memory chunks and round trip through irregular parts", async () => {
	const snap = fixture();
	const block = new Uint8Array(4096);
	block[13] = 99;
	snap.disks = [{ ...snap.disks[0]!, overlay: new Map([[3, block]]) }];
	const contiguous = encodeSnapshot(snap);
	const hlen = new DataView(contiguous.buffer, contiguous.byteOffset, contiguous.byteLength).getUint32(8, true);
	const header = JSON.parse(new TextDecoder().decode(contiguous.subarray(12, 12 + hlen))) as { version: number; disks: Array<{ overlayBytes?: number }> };
	assert.equal(header.version, 2);
	assert.ok(header.disks[0]?.overlayBytes);
	const encodedParts = [...encodeSnapshotParts(snap)];
	const streamed = concat(encodedParts);
	assert.deepEqual(streamed, contiguous);
	assert.ok(encodedParts.some((part) => part.buffer === snap.memory.buffer), "memory chunks are zero-copy views");
	assert.ok(encodedParts.some((part) => part === block), "overlay blocks are zero-copy views");
	const got = await decodeSnapshotParts(split(contiguous, [1, 17, 4093, 8191]));
	assertRoundTrip(snap, got);
	assert.deepEqual(got.disks[0]?.overlay?.get(3), block);
	assert.throws(() => decodeSnapshot(contiguous.subarray(0, contiguous.length - 1)), /invalid disk overlay|truncated/);
	await assert.rejects(decodeSnapshotParts([contiguous.subarray(0, contiguous.length - 1)]), /invalid disk overlay|truncated/);
	for (const delta of [-1, 1]) {
		const bad = withHeader(contiguous, (h) => {
			(h.disks as Array<{ overlayBytes: number }>)[0]!.overlayBytes += delta;
		});
		assert.throws(() => decodeSnapshot(bad), /invalid .*disk overlay/);
		await assert.rejects(decodeSnapshotParts(split(bad, [5, 4093, 8191])), /invalid .*disk overlay/);
	}
});


test("streaming decoding accepts a web ReadableStream directly", async () => {
	const snap = fixture();
	const parts = split(encodeSnapshot(snap), [3, 1024, CHUNK + 5]);
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			for (const part of parts) controller.enqueue(part);
			controller.close();
		},
	});
	const got = await decodeSnapshotParts(stream);
	assertRoundTrip(snap, got);
});

test("a malformed web ReadableStream is cancelled when decoding rejects", async () => {
	let cancelled = false;
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			controller.enqueue(new Uint8Array(64));
			controller.enqueue(encodeSnapshot(fixture()));
		},
		cancel() {
			cancelled = true;
		},
	});
	await assert.rejects(decodeSnapshotParts(stream), /not an unkernel snapshot/);
	assert.equal(cancelled, true);
});

test("a Node file stream decodes through small real backpressure parts", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "kwsnap-stream-"));
	try {
		const snap = fixture();
		const file = path.join(dir, "machine.kwsnap");
		writeFileSync(file, encodeSnapshot(snap));
		const got = await decodeSnapshotParts(createReadStream(file, { highWaterMark: 8191 }));
		assertRoundTrip(snap, got);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("strict decoding rejects truncated and trailing bytes", async () => {
	const bytes = encodeSnapshot(fixture());
	await assert.rejects(decodeSnapshotParts([bytes.subarray(0, bytes.length - 1)]), /truncated memory chunks|truncated/);
	await assert.rejects(decodeSnapshotParts([bytes, new Uint8Array([0])]), /trailing/);
	assert.throws(() => decodeSnapshot(bytes.subarray(0, bytes.length - 1)), /truncated memory chunks/);
	assert.throws(() => decodeSnapshot(concat([bytes, new Uint8Array([0])])), /trailing bytes/);
});

test("strict decoding rejects duplicate, out-of-order and out-of-range memory chunks", async () => {
	const bytes = encodeSnapshot(fixture());
	const offsets = chunkIndexOffsets(bytes);
	assert.equal(offsets.length, 2);
	for (const [name, write] of [
		["duplicate", (b: Uint8Array) => new DataView(b.buffer).setUint32(offsets[1]!, 0, true)],
		["out-of-order", (b: Uint8Array) => {
			new DataView(b.buffer).setUint32(offsets[0]!, 2, true);
			new DataView(b.buffer).setUint32(offsets[1]!, 0, true);
		}],
		["out-of-range", (b: Uint8Array) => new DataView(b.buffer).setUint32(offsets[0]!, 99, true)],
	] as const) {
		const bad = bytes.slice();
		write(bad);
		await assert.rejects(decodeSnapshotParts([bad]), /memory chunks are not strictly ascending|outside the memory/, name);
		assert.throws(() => decodeSnapshot(bad), /memory chunks are not strictly ascending|outside the memory/, name);
	}
});

function withHeader(bytes: Uint8Array, edit: (h: Record<string, unknown>) => void): Uint8Array {
	const magic = "KWSNAP1\n".length;
	const hlen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(magic, true);
	const headerAt = magic + 4;
	const h = JSON.parse(new TextDecoder().decode(bytes.subarray(headerAt, headerAt + hlen))) as Record<string, unknown>;
	edit(h);
	const edited = new TextEncoder().encode(JSON.stringify(h));
	const rest = bytes.subarray(headerAt + hlen);
	const out = new Uint8Array(magic + 4 + edited.length + rest.length);
	out.set(bytes.subarray(0, magic), 0);
	new DataView(out.buffer).setUint32(magic, edited.length, true);
	out.set(edited, headerAt);
	out.set(rest, headerAt + edited.length);
	return out;
}


test("legacy headers without cpus or devices decode with their defaults", async () => {
	const bytes = withHeader(encodeSnapshot(fixture()), (h) => {
		delete h.cpus;
		delete h.devices;
	});
	const got = await decodeSnapshotParts([bytes]);
	assert.equal(got.cpus, 1);
	assert.deepEqual(got.devices, {});
});

test("strict decoding rejects a bad magic, version and malformed sizes", async () => {
	const bytes = encodeSnapshot(fixture());
	assert.throws(() => decodeSnapshot(new Uint8Array(bytes.length)), /not an unkernel snapshot/);
	await assert.rejects(decodeSnapshotParts([new Uint8Array(bytes.length)]), /not an unkernel snapshot/);
	for (const [edit, pattern] of [
		[(h: Record<string, unknown>) => { h.version = 3; }, /unsupported snapshot version 3/],
		[(h: Record<string, unknown>) => { h.memoryBytes = 4096; }, /memoryBytes/],
		[(h: Record<string, unknown>) => { h.inputBytes = -1; }, /inputBytes/],
		[(h: Record<string, unknown>) => { h.chunks = 99; }, /chunks/],
		[(h: Record<string, unknown>) => { h.disks = null; }, /disks/],
		[(h: Record<string, unknown>) => { h.devices = null; }, /devices/],
	] as const) {
		const bad = withHeader(bytes, edit);
		assert.throws(() => decodeSnapshot(bad), pattern);
		await assert.rejects(decodeSnapshotParts([bad]), pattern);
	}
});
