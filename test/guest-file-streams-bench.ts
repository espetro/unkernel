// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-memory shape of buffered versus streaming guest-file transfer with
// the transport cost removed. The fake transport samples RSS when bytes
// reach it; a real kernel adds vsock/kernel cost in both cases.
//
//   node --expose-gc test/guest-file-streams-bench.ts

import { writeFileSync, rmSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { downloadGuestFile, downloadGuestFileStream, uploadGuestFile, uploadGuestFileStream } from "../js/node/guest-files.ts";
import type { GuestFileExecutor, GuestFileSpawner } from "../js/core/guest-files.ts";
import type { PipeOptions, Subprocess } from "../js/core/tty.ts";

const SIZE = 64 * 1024 * 1024;
const CHUNK = 64 * 1024;
const dir = path.join(tmpdir(), `unkernel-guest-stream-bench-${process.pid}`);
mkdirSync(dir, { recursive: true });
const input = path.join(dir, "input.bin");
writeFileSync(input, new Uint8Array(SIZE));

let sample = () => {};
function note(): void {
	sample();
}

function emptyStream(): ReadableStream<Uint8Array> {
	return new ReadableStream({ start(c) { c.close(); } });
}

function fakeVm(stdoutChunks?: Uint8Array[], bufferedStdout?: () => Uint8Array): GuestFileExecutor & GuestFileSpawner {
	const vm = {
		exec: async () => {
			note();
			return { stdout: bufferedStdout?.() ?? "", stderr: "", exitCode: 0, signal: null };
		},
		spawn: async (_file: string, _args?: readonly string[], _opts?: PipeOptions) => {
			let at = 0;
			const stdin = new WritableStream<Uint8Array | string>({
				async write() {
					await new Promise((resolve) => setImmediate(resolve));
					note();
				},
			});
			const stdout = new ReadableStream<Uint8Array>({
				pull(c) {
					if (!stdoutChunks || at >= stdoutChunks.length) c.close();
					else c.enqueue(stdoutChunks[at++]!);
				},
			});
			const stderr = emptyStream();
			return {
				pid: 1,
				exitCode: null,
				version: 1,
				features: 0,
				stdin,
				stdout,
				stderr,
				kill() {},
				close: async () => {},
				ended: Promise.resolve({ type: "exit", code: 0 }),
			} as unknown as Subprocess;
		},
	};
	return vm as unknown as GuestFileExecutor & GuestFileSpawner;
}

function touchedBytes(size: number): Uint8Array {
	const out = new Uint8Array(size);
	for (let i = 0; i < out.length; i += 4096) out[i] = i & 0xff;
	return out;
}

async function memoryMiB(fn: () => Promise<unknown>): Promise<number> {
	(globalThis as { gc?: () => void }).gc?.();
	await new Promise((resolve) => setTimeout(resolve, 10));
	const before = process.memoryUsage().rss;
	let peak = before;
	sample = () => {
		const now = process.memoryUsage().rss;
		if (now > peak) peak = now;
	};
	const interval = setInterval(sample, 1);
	try {
		await fn();
		sample();
		return (peak - before) / 1048576;
	} finally {
		clearInterval(interval);
		sample = () => {};
	}
}

try {
	const median = (xs: number[]) => xs.sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
	const rounds = async (fn: () => Promise<unknown>) => {
		const out: number[] = [];
		for (let i = 0; i < 3; i++) out.push(await memoryMiB(fn));
		return median(out);
	};
	const uploadBuffered = await rounds(() => uploadGuestFile(fakeVm(), input, "/data/file"));
	const uploadStreaming = await rounds(() => uploadGuestFileStream(fakeVm(), input, "/data/file"));

	// 32 rotating bounded chunks feed 64 MiB without preallocating the payload.
	const rotating: Uint8Array[] = [];
	for (let i = 0; i < 32; i++) rotating.push(new Uint8Array(CHUNK));
	const streamChunks: Uint8Array[] = [];
	for (let i = 0; i < SIZE / CHUNK; i++) streamChunks.push(rotating[i % rotating.length]!);

	const outBuffered = path.join(dir, "out-buffered.bin");
	const downloadBuffered = await rounds(() => downloadGuestFile(fakeVm(undefined, () => touchedBytes(SIZE)), "/data/file", outBuffered));
	rmSync(outBuffered, { force: true });
	const outStreaming = path.join(dir, "out-streaming.bin");
	const downloadStreaming = await rounds(() => downloadGuestFileStream(fakeVm(streamChunks), "/data/file", outStreaming));
	rmSync(outStreaming, { force: true });

	console.log(`${SIZE / 1048576} MiB payload, fake transport, ${new Date().toISOString().slice(0, 10)}`);
	console.log(`upload median peak RSS over baseline: buffered ${uploadBuffered.toFixed(1)} MiB, streaming ${uploadStreaming.toFixed(1)} MiB`);
	console.log(`download median peak RSS over baseline: buffered ${downloadBuffered.toFixed(1)} MiB, streaming ${downloadStreaming.toFixed(1)} MiB`);
} finally {
	rmSync(dir, { recursive: true, force: true });
}
