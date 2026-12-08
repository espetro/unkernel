// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Wire-level WASI failure taxonomy tests: no kernel, only kwwasi's START,
// MODULE, DATA and END frames over a fake vsock connection.
//
//   node --test test/wasi-failures.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { serveWasiProgramsWith, type WasiExecServer } from "../js/core/wasi-exec.ts";
import { Enc, OP_DATA, OP_END, OP_EXIT, OP_MODULE, OP_START, WASI_FAILURE, WASI_PROTOCOL_VERSION, serveWasiProgram, wasiFailureMessage, type WasiFromProgram, type WasiToProgram } from "../js/core/wasi-program.ts";
import type { Vsock, VsockConnection, VsockListener } from "../js/core/vsock.ts";

const utf8 = new TextEncoder();
const utf8d = new TextDecoder();

function cat(parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((n, b) => n + b.length, 0));
	let at = 0;
	for (const b of parts) {
		out.set(b, at);
		at += b.length;
	}
	return out;
}

function startFrame(name: string, size: number, version = WASI_PROTOCOL_VERSION): { frame: Uint8Array; identity: Uint8Array } {
	const identity = new Uint8Array(48);
	new DataView(identity.buffer).setBigUint64(0, BigInt(size), true);
	const frame = new Enc()
		.u32(version)
		.u32(1)
		.u32(0)
		.u32(0)
		.bytes(identity)
		.u64(0n)
		.u64(0n)
		.str(utf8.encode(name))
		.frame(OP_START);
	return { frame, identity };
}

function frameOp(frame: Uint8Array): number {
	return new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(0, true);
}

function decodeExit(frame: Uint8Array): { code: number; msg: string } {
	const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
	assert.equal(dv.getUint32(0, true), OP_EXIT);
	return { code: dv.getUint32(8, true), msg: utf8d.decode(frame.subarray(12)) };
}

class FakeConn implements VsockConnection {
	readonly localPort = 1021;
	readonly remotePort = 3;
	readonly readable: ReadableStream<Uint8Array>;
	readonly writable: WritableStream<Uint8Array | string>;
	readonly closed = new Promise<"closed" | "reset">(() => {});
	readonly sent: Uint8Array[] = [];
	#input!: ReadableStreamDefaultController<Uint8Array>;
	#onWrite: ((frame: Uint8Array, conn: FakeConn) => void) | undefined;

	constructor(input: Uint8Array, onWrite?: (frame: Uint8Array, conn: FakeConn) => void) {
		this.readable = new ReadableStream({ start: (c) => (this.#input = c) });
		this.#onWrite = onWrite;
		this.writable = new WritableStream({
			write: (chunk) => {
				const frame = typeof chunk === "string" ? utf8.encode(chunk) : chunk.slice();
				this.sent.push(frame);
				this.#onWrite?.(frame, this);
			},
		});
		queueMicrotask(() => this.push(input));
	}

	push(bytes: Uint8Array): void {
		try {
			this.#input.enqueue(bytes);
		} catch {}
	}
	end(): void {
		try {
			this.#input.close();
		} catch {}
	}
	close(): void {}
	reset(): void {}
}

function fakeVsock(): { vsock: Vsock; connect: (conn: VsockConnection) => void } {
	let onConnection: ((conn: VsockConnection) => void) | undefined;
	const vsock = {
		listen: (_port: number, h: (conn: VsockConnection) => void): VsockListener => {
			onConnection = h;
			return { port: 1021, accept: () => new Promise(() => {}), close() {}, [Symbol.asyncIterator]: async function* () {} } as unknown as VsockListener;
		},
	} as unknown as Vsock;
	return { vsock, connect: (conn) => onConnection?.(conn) };
}

function server(vsock: Vsock, maxModuleBytes = 1024): WasiExecServer {
	return serveWasiProgramsWith(vsock, {
		maxModuleBytes,
		spawn: () => {
			throw new Error("the validation cases end before a worker starts");
		},
		log: () => {},
	});
}

function wasm(parts: number[][]): Uint8Array {
	return new Uint8Array(parts.flat());
}

/** A module exporting an empty `_start` function, and no memory. */
const START_NO_MEMORY = wasm([
	[0, 97, 115, 109, 1, 0, 0, 0],
	[1, 4, 1, 0x60, 0, 0],
	[3, 2, 1, 0],
	[7, 10, 1, 6, ...utf8.encode("_start"), 0, 0],
	[10, 4, 1, 2, 0, 0x0b],
]);

/** A module exporting memory and a `_start` that is one unreachable. */
const START_UNREACHABLE = wasm([
	[0, 97, 115, 109, 1, 0, 0, 0],
	[1, 4, 1, 0x60, 0, 0],
	[3, 2, 1, 0],
	[5, 3, 1, 0, 1],
	[7, 19, 2, 6, ...utf8.encode("_start"), 0, 0, 6, ...utf8.encode("memory"), 2, 0],
	[10, 5, 1, 3, 0, 0x00, 0x0b],
]);

class ProgramPort {
	readonly out: WasiFromProgram[] = [];
	#handler: ((msg: WasiToProgram) => void) | undefined;
	post(msg: WasiFromProgram): void {
		this.out.push(msg);
	}
	listen(handler: (msg: WasiToProgram) => void): void {
		this.#handler = handler;
	}
	start(module: WebAssembly.Module, name: string): void {
		this.#handler?.({
			t: "start",
			module,
			name,
			args: [],
			env: [],
			preopens: [],
			clock: { real: 0n, mono: 0n, start: 0n },
		});
	}
}

async function runWorkerProgram(bytes: Uint8Array, name: string): Promise<WasiFromProgram> {
	const port = new ProgramPort();
	serveWasiProgram(port);
	port.start(await WebAssembly.compile(bytes as BufferSource), name);
	await waitFor(`${name} to exit`, () => port.out.some((msg) => msg.t === "exit"));
	return port.out.find((msg) => msg.t === "exit")!;
}

async function waitFor(what: string, f: () => boolean): Promise<void> {
	for (let i = 0; i < 100; i++) {
		if (f()) return;
		await new Promise((resolve) => setTimeout(resolve, 5));
	}
	throw new Error(`timed out waiting for ${what}`);
}

test("an old START protocol is rejected with a stable code and counted", async () => {
	const { vsock, connect } = fakeVsock();
	const srv = server(vsock);
	const start = startFrame("old", 8, WASI_PROTOCOL_VERSION - 1);
	const conn = new FakeConn(start.frame);
	connect(conn);
	await waitFor("EXIT", () => conn.sent.some((frame) => frameOp(frame) === OP_EXIT));
	const exit = decodeExit(conn.sent.find((frame) => frameOp(frame) === OP_EXIT)!);
	assert.equal(exit.code, 126);
	assert.equal(exit.msg, `kwwasi: ${wasiFailureMessage(WASI_FAILURE.ProtocolVersion, `protocol version ${WASI_PROTOCOL_VERSION - 1}, the host speaks ${WASI_PROTOCOL_VERSION}`)}`);
	assert.equal(srv.stats.rejected, 1);
	assert.equal(srv.stats.failureCodes[WASI_FAILURE.ProtocolVersion], 1);
	srv.close();
});

test("an oversized module is rejected before its bytes transfer", async () => {
	const { vsock, connect } = fakeVsock();
	const srv = server(vsock, 16);
	const start = startFrame("large", 17);
	const conn = new FakeConn(start.frame);
	connect(conn);
	await waitFor("EXIT", () => conn.sent.some((frame) => frameOp(frame) === OP_EXIT));
	const exit = decodeExit(conn.sent.find((frame) => frameOp(frame) === OP_EXIT)!);
	assert.match(exit.msg, /^kwwasi: KWASI_MODULE_TOO_LARGE: large: 17 bytes/);
	assert.equal(srv.stats.rejected, 1);
	assert.equal(srv.stats.failureCodes[WASI_FAILURE.ModuleTooLarge], 1);
	assert.equal(srv.stats.received, 0, "no module bytes were received");
	srv.close();
});

test("an invalid module is rejected after transfer with a stable code", async () => {
	const { vsock, connect } = fakeVsock();
	const srv = server(vsock);
	const bad = new Uint8Array([1, 2, 3]);
	const start = startFrame("bad", bad.length);
	const conn = new FakeConn(start.frame, (frame, self) => {
		if (frameOp(frame) !== OP_MODULE) return;
		self.push(cat([
			new Enc().bytes(bad).frame(OP_DATA),
			new Enc().bytes(start.identity).frame(OP_END),
		]));
	});
	connect(conn);
	await waitFor("EXIT", () => conn.sent.some((frame) => frameOp(frame) === OP_EXIT));
	const exit = decodeExit(conn.sent.find((frame) => frameOp(frame) === OP_EXIT)!);
	assert.match(exit.msg, /^kwwasi: KWASI_MODULE_INVALID: bad: not a valid WebAssembly module:/);
	assert.equal(srv.stats.rejected, 1);
	assert.equal(srv.stats.failureCodes[WASI_FAILURE.ModuleInvalid], 1);
	assert.equal(srv.stats.received, 1, "the host counts the bytes it did transfer");
	srv.close();
});

test("a valid module without _start is rejected before a worker starts", async () => {
	const { vsock, connect } = fakeVsock();
	const srv = server(vsock);
	const empty = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
	const start = startFrame("empty", empty.length);
	const conn = new FakeConn(start.frame, (frame, self) => {
		if (frameOp(frame) !== OP_MODULE) return;
		self.push(cat([
			new Enc().bytes(empty).frame(OP_DATA),
			new Enc().bytes(start.identity).frame(OP_END),
		]));
	});
	connect(conn);
	await waitFor("EXIT", () => conn.sent.some((frame) => frameOp(frame) === OP_EXIT));
	const exit = decodeExit(conn.sent.find((frame) => frameOp(frame) === OP_EXIT)!);
	assert.equal(exit.msg, "kwwasi: KWASI_START_MISSING: empty: no _start export (not a WASI command)");
	assert.equal(srv.stats.rejected, 1);
	assert.equal(srv.stats.failureCodes[WASI_FAILURE.StartMissing], 1);
	assert.equal(srv.stats.workers, 0);
	srv.close();
});

test("a missing module transfer is counted as a rejection", async () => {
	const { vsock, connect } = fakeVsock();
	const srv = server(vsock);
	const start = startFrame("gone", 3);
	const conn = new FakeConn(start.frame, (frame, self) => {
		if (frameOp(frame) === OP_MODULE) self.end();
	});
	connect(conn);
	await waitFor("the missing-module counter", () => (srv.stats.failureCodes[WASI_FAILURE.ModuleMissing] ?? 0) === 1);
	assert.equal(srv.stats.rejected, 1);
	assert.equal(srv.stats.failureCodes[WASI_FAILURE.ModuleMissing], 1);
	srv.close();
});

test("a worker reports a missing memory export with its stable failure code", async () => {
	const exit = await runWorkerProgram(START_NO_MEMORY, "nomem");
	assert.equal(exit.t, "exit");
	if (exit.t !== "exit") return;
	assert.equal(exit.code, 126);
	assert.equal(exit.failed, true);
	assert.equal(exit.failure, WASI_FAILURE.MemoryExportMissing);
	assert.match(exit.msg, /^kwwasi: KWASI_MEMORY_EXPORT_MISSING: nomem: exports no memory$/);
});
test("a worker reports a wasm trap with its stable failure code", async () => {
	const exit = await runWorkerProgram(START_UNREACHABLE, "trap");
	assert.equal(exit.t, "exit");
	if (exit.t !== "exit") return;
	assert.equal(exit.code, 134);
	assert.equal(exit.failed, true);
	assert.equal(exit.failure, WASI_FAILURE.Trap);
	assert.match(exit.msg, /^kwwasi: KWASI_TRAP: trap: wasm trap:/);
});
