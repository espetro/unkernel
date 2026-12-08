// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Microbenchmark of the HTTP disk shapes in core/block.ts: one monolithic
// image versus the same logical image split into fixed-size parts. This uses
// localhost HTTP, so times are comparative smoke measurements rather than
// network or CDN performance numbers; request and byte counts are the durable
// metrics.
//
//   node test/http-parts-bench.ts [--quick]

import { createServer } from "node:http";
import type { Server } from "node:http";
import { HttpBase, HttpPartsBase } from "../js/core/block.ts";

const quick = process.argv.includes("--quick");
const partSize = quick ? 768 * 1024 : 2 * 1024 * 1024;
const parts = 3;
const size = partSize * parts;
const prefetch = quick ? partSize + 128 * 1024 : partSize + 512 * 1024;
const readLen = 128 * 1024;
const byteAt = (at: number) => (at * 31 + Math.floor(at / 4096) * 17) & 0xff;

interface BenchServer {
	server: Server;
	port: number;
	requests: Array<{ path: string; start: number; end: number }>;
	close(): Promise<void>;
}

async function benchServer(): Promise<BenchServer> {
	const requests: BenchServer["requests"] = [];
	const server = createServer((req, res) => {
		const url = new URL(req.url ?? "/", "http://x");
		const part = url.pathname === "/img" ? -1 : Number(/^\/part(\d+)$/.exec(url.pathname)?.[1] ?? -2);
		if (part < -1 || part >= parts) {
			res.writeHead(404).end();
			return;
		}
		const base = part < 0 ? 0 : part * partSize;
		const end = part < 0 ? size : partSize;
		const total = end;
		const range = /^bytes=(\d+)-(\d+)?$/.exec(req.headers.range ?? "");
		const start = range ? Math.min(total, Number(range[1])) : 0;
		const stop = range ? Math.min(total - 1, range[2] === undefined ? total - 1 : Number(range[2])) : total - 1;
		requests.push({ path: url.pathname, start, end: stop + 1 });
		const len = Math.max(0, stop - start + 1);
		res.writeHead(range ? 206 : 200, {
			"content-length": len,
			"accept-ranges": "bytes",
			"content-range": `bytes ${start}-${stop}/${total}`,
			etag: `"${url.pathname}-v1"`,
		});
		if (req.method === "HEAD") {
			res.end();
			return;
		}
		const out = new Uint8Array(len);
		for (let i = 0; i < len; i++) out[i] = byteAt(base + start + i);
		res.end(out);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	return {
		server,
		port: (server.address() as { port: number }).port,
		requests,
		close: () => new Promise((resolve, reject) => server.close((e) => e ? reject(e) : resolve())),
	};
}

async function until(done: () => boolean, what: string): Promise<void> {
	const end = performance.now() + 5000;
	while (!done()) {
		if (performance.now() > end) throw new Error(`timed out waiting for ${what}`);
		await new Promise((resolve) => setTimeout(resolve, 1));
	}
}

async function measure(shape: "single" | "multipart"): Promise<Record<string, string | number>> {
	const s = await benchServer();
	try {
		const root = `http://127.0.0.1:${s.port}`;
		const open = async (prefetching: boolean) => shape === "single"
			? HttpBase.open(`${root}/img`, { prefetch: prefetching ? prefetch : false, readAhead: false })
			: HttpPartsBase.open(Array.from({ length: parts }, (_, i) => `${root}/part${i}`), partSize, { prefetch: prefetching ? prefetch : false, readAhead: false });

		const http = () => ({ requests: s.requests.length, bytes: s.requests.reduce((n, r) => n + r.end - r.start, 0) });
		const coldBefore = http();
		const cold = await open(false);
		const coldOpened = http();
		const tRead = performance.now();
		const readOff = partSize - readLen / 2;
		const data = await cold.read(readOff, readLen);
		const coldMs = performance.now() - tRead;
		for (let i = 0; i < readLen; i++) if (data[i] !== byteAt(readOff + i)) throw new Error("multipart benchmark data mismatch");
		const coldAfter = http();

		const warm = await open(true);
		const warmOpened = http();
		const tPrefetch = performance.now();
		await until(() => warm.stats.prefetchState === "done", "prefetch");
		const prefetchMs = performance.now() - tPrefetch;
		const warmAfter = http();
		return {
			shape,
			open_requests: coldOpened.requests - coldBefore.requests,
			open_bytes: coldOpened.bytes - coldBefore.bytes,
			cold_ms: Number(coldMs.toFixed(2)),
			cold_requests: coldAfter.requests - coldOpened.requests,
			cold_bytes: coldAfter.bytes - coldOpened.bytes,
			prefetch_ms: Number(prefetchMs.toFixed(2)),
			prefetch_requests: warmAfter.requests - warmOpened.requests,
			prefetch_bytes: warmAfter.bytes - warmOpened.bytes,
		};
	} finally {
		await s.close();
	}
}

const rows = [await measure("single"), await measure("multipart")];
console.log(`| shape | part size | logical size | open probes | probe bytes | 128 KiB boundary read | read requests | read bytes | ${prefetch / 1024} KiB prefetch | prefetch requests | prefetch bytes |`);
console.log("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
for (const r of rows)
	console.log(`| ${r.shape} | ${shapePartSize(String(r.shape)) / 1024} KiB | ${size / 1024} KiB | ${r.open_requests} | ${r.open_bytes} | ${r.cold_ms} ms | ${r.cold_requests} | ${r.cold_bytes} | ${r.prefetch_ms} ms | ${r.prefetch_requests} | ${r.prefetch_bytes} |`);

function shapePartSize(shape: string): number {
	return shape === "single" ? size : partSize;
}
