// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// One-shot measurement for generation-backed Node data disks. This uses a
// synthetic sparse 1 GiB template so the seed work is measurable without
// writing a full disk image.
//
//   node test/generation-data-disk-bench.ts
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { openFileGenerationDataDisk } from "../js/node/generation-disk.ts";

const BLOCK = 4096;
const ROUNDS = 20;

function median(values: number[]): number {
	const sorted = values.slice().sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

async function time<T>(fn: () => Promise<T> | T): Promise<{ ms: number; value: T }> {
	const start = process.hrtime.bigint();
	const value = await fn();
	return { ms: Number(process.hrtime.bigint() - start) / 1e6, value };
}

const blocks: Array<[number, Uint8Array]> = [];
for (let i = 0; i < 256; i++) blocks.push([i * 7, new Uint8Array(BLOCK).fill((i % 251) + 1)]);
const template = encodeKwsparse({ size: 1024 * 1048576, blocks });
const logicalSeedBytes = blocks.length * BLOCK;

const dir = await mkdtemp(join(tmpdir(), "unkernel-generation-data-bench-"));
try {
	const first = await time(() => openFileGenerationDataDisk({ dir, template, log: () => {} }));
	const scan = await scanFileChunkStoreEntries(join(dir, ".chunks"));
	const physicalSeedBytes = scan.entries.reduce((n, entry) => n + entry.bytes, 0);
	await first.value.close();

	const reopenMs: number[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		reopenMs.push((await time(async () => {
			const opened = await openFileGenerationDataDisk({ dir, template, log: () => {} });
			try {
				if (opened.seeded) throw new Error("unexpected reseed");
			} finally {
				await opened.close();
			}
		})).ms);
	}

	const write = await openFileGenerationDataDisk({ dir, template, log: () => {} });
	const flushMs: number[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		flushMs.push((await time(async () => {
			await write.disk.write((2048 + i) * BLOCK, [new Uint8Array(BLOCK).fill(i + 1)]);
			await write.disk.flush();
		})).ms);
	}

	await write.close();
	const preSnapshotScan = await scanFileChunkStoreEntries(join(dir, ".chunks"));
	const snapshot = await openFileGenerationDataDisk({ dir, template, snapshot: true, log: () => {} });
	const snapshotFlushMs: number[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		snapshotFlushMs.push((await time(async () => {
			await snapshot.disk.write((4096 + i) * BLOCK, [new Uint8Array(BLOCK).fill(i + 1)]);
			await snapshot.disk.flush();
		})).ms);
	}
	const snapshotScan = await scanFileChunkStoreEntries(join(dir, ".chunks"));
	await snapshot.close();

	console.log(JSON.stringify({
		templateMiB: 1024,
		seedBlocks: blocks.length,
		logicalSeedBytes,
		seedChunks: scan.entries.length,
		physicalSeedBytes,
		firstOpenMs: Number(first.ms.toFixed(2)),
		reopenMedianMs: Number(median(reopenMs).toFixed(2)),
		writeFlushMedianMs: Number(median(flushMs).toFixed(2)),
		snapshotFlushMedianMs: Number(median(snapshotFlushMs).toFixed(2)),
		snapshotCatalogChunkDelta: snapshotScan.entries.length - preSnapshotScan.entries.length,
		rounds: ROUNDS,
	}, null, 2));
} finally {
	await rm(dir, { recursive: true, force: true });
}
