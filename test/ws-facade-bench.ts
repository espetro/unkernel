// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Microbenchmark of websocketOver() and its browser-shaped facade over a
// loopback TCP echo server. This measures host-side framing/facade overhead,
// not guest kernel throughput: network namespaces, vsock and CPU emulation
// are outside it.
//
//   node test/ws-facade-bench.ts [--quick]

import { createHash } from "node:crypto";
import { createServer, connect as tcpConnect } from "node:net";
import { Duplex } from "node:stream";
import { performance } from "node:perf_hooks";
import type { GuestConnect } from "../js/core/http.ts";
import { guestWebSocketConstructor, websocketOver } from "../js/core/ws.ts";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const quick = process.argv.includes("--quick");
const warmup = quick ? 20 : 100;
const rounds = quick ? 200 : 500;
const repeats = quick ? 2 : 5;

function unmaskedFrame(op: number, payload: Uint8Array): Buffer {
	const n = payload.length;
	const h = n < 126 ? Buffer.from([0x80 | op, n]) : n < 65536 ? Buffer.from([0x80 | op, 126, n >> 8, n & 255]) : Buffer.alloc(10);
	if (n >= 65536) { h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); }
	return Buffer.concat([h, payload]);
}

async function echoServer() {
	const server = createServer((socket) => {
		let buf = Buffer.alloc(0);
		let open = false;
		socket.on("data", (chunk) => {
			buf = Buffer.concat([buf, chunk]);
			if (!open) {
				const end = buf.indexOf("\r\n\r\n");
				if (end < 0) return;
				const head = buf.subarray(0, end).toString("latin1");
				const key = /sec-websocket-key: ([^\r\n]+)/i.exec(head)?.[1]?.trim() ?? "";
				const accept = createHash("sha1").update(key + GUID).digest("base64");
				socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
				buf = buf.subarray(end + 4);
				open = true;
			}
			for (;;) {
				if (buf.length < 2) return;
				let len = buf[1]! & 127;
				let off = 2;
				if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
				else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
				if (buf.length < off + 4 + len) return;
				const mask = buf.subarray(off, off + 4);
				const payload = Buffer.from(buf.subarray(off + 4, off + 4 + len));
				for (let i = 0; i < len; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
				const op = buf[0]! & 15;
				buf = buf.subarray(off + 4 + len);
				if (op === 1 || op === 2) socket.write(unmaskedFrame(op, payload));
				else if (op === 8) socket.write(unmaskedFrame(8, payload));
			}
		});
		socket.on("error", () => {});
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const at = (server.address() as { port: number }).port;
	const connect: GuestConnect = async () => {
		const socket = tcpConnect(at, "127.0.0.1");
		await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
		return Duplex.toWeb(socket) as unknown as { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array> };
	};
	return { server, connect };
}

function stats(times: number[]): { median: number; p95: number } {
	const sorted = [...times].sort((a, b) => a - b);
	return { median: sorted[Math.floor(sorted.length / 2)]!, p95: sorted[Math.floor(sorted.length * 0.95)]! };
}

async function lowlevel(connect: GuestConnect): Promise<{ median: number; p95: number }> {
	const ws = await websocketOver(connect, "ws://localhost/");
	const reader = ws.messages.getReader();
	const message = "x".repeat(24);
	const round = async () => {
		await ws.send(message);
		await reader.read();
	};
	for (let i = 0; i < warmup; i++) await round();
	const times: number[] = [];
	for (let i = 0; i < rounds; i++) {
		const t = performance.now();
		await round();
		times.push(performance.now() - t);
	}
	ws.close();
	await ws.closed;
	reader.releaseLock();
	return stats(times);
}

async function facade(connect: GuestConnect): Promise<{ median: number; p95: number }> {
	const WS = guestWebSocketConstructor(connect);
	const ws = new WS("ws://localhost/");
	await new Promise<void>((resolve) => ws.addEventListener("open", () => resolve(), { once: true }));
	const waiting: Array<() => void> = [];
	let unread = 0;
	ws.addEventListener("message", () => {
		unread++;
		waiting.shift()?.();
	});
	const read = async () => {
		if (!unread) await new Promise<void>((resolve) => waiting.push(resolve));
		unread--;
	};
	const message = "x".repeat(24);
	const round = async () => {
		ws.send(message);
		await read();
	};
	for (let i = 0; i < warmup; i++) await round();
	const times: number[] = [];
	for (let i = 0; i < rounds; i++) {
		const t = performance.now();
		await round();
		times.push(performance.now() - t);
	}
	ws.close();
	await ws.closed;
	return stats(times);
}

const { server, connect } = await echoServer();
try {
	const lowRuns: Array<{ median: number; p95: number }> = [];
	const facadeRuns: Array<{ median: number; p95: number }> = [];
	for (let i = 0; i < repeats; i++) {
		// Alternate the order on each repeat so warmup or host scheduling does not always favor one shape.
		if (i % 2) {
			facadeRuns.push(await facade(connect));
			lowRuns.push(await lowlevel(connect));
		} else {
			lowRuns.push(await lowlevel(connect));
			facadeRuns.push(await facade(connect));
		}
	}
	const low = stats(lowRuns.map((r) => r.median));
	const browser = stats(facadeRuns.map((r) => r.median));
	const delta = (browser.median - low.median) / low.median * 100;
	console.log(`round trips: ${repeats} repeats x ${rounds} sequential 24-byte text messages after ${warmup} warmup`);
	console.log(`websocketOver median of medians ${low.median.toFixed(3)} ms`);
	console.log(`browser facade median of medians ${browser.median.toFixed(3)} ms`);
	console.log(`facade delta ${browser.median - low.median >= 0 ? "+" : ""}${(browser.median - low.median).toFixed(3)} ms (${delta >= 0 ? "+" : ""}${delta.toFixed(1)}%) at the loopback noise floor, not guest throughput`);
} finally {
	server.close();
}
