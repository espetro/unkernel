// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Guest-file transfer helpers with a fake exec transport. These tests pin
// the command shape, byte preservation and failure behavior; the real-kernel
// matrix exercises exec() itself.
//
//   node --test test/guest-files.test.ts

import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { GuestFileError, readGuestFile, readGuestFileStream, writeGuestFile, writeGuestFileStream, type GuestFileExecutor, type GuestFileSpawner } from "../js/core/guest-files.ts";
import { downloadGuestFile, downloadGuestFileStream, uploadGuestFile, uploadGuestFileStream } from "../js/node/guest-files.ts";
import type { ExecOptions, ExecResult, PipeOptions, Subprocess } from "../js/core/tty.ts";

type Call = { file: string; args: readonly string[] | undefined; opts: ExecOptions | undefined };

function fakeExec(run: (call: Call) => ExecResult<string | Uint8Array> | Promise<ExecResult<string | Uint8Array>>): { vm: GuestFileExecutor; calls: Call[] } {
	const calls: Call[] = [];
	const vm = {
		exec: async (file: string, args?: readonly string[], opts?: ExecOptions) => {
			const call = { file, args, opts };
			calls.push(call);
			return run(call);
		},
	} as unknown as GuestFileExecutor;
	return { vm, calls };
}

test("writeGuestFile passes bytes unchanged and creates the parent directory", async () => {
	const input = new Uint8Array([0, 1, 2, 0xff, 0xfe, 10]);
	const { vm, calls } = fakeExec((call) => {
		assert.equal(call.file, "sh");
		assert.deepEqual(call.args, ["-c", 'mkdir -p "$1" && cat > "$2" && chmod "$3" "$2"', "unkernel-write-file", "/data/nested", "/data/nested/blob.bin", "600"]);
		assert.equal(call.opts?.input, input);
		return { stdout: "", stderr: "", exitCode: 0, signal: null };
	});
	const bytes = await writeGuestFile(vm, "/data/nested/blob.bin", input, { mode: 0o600, user: "root" });
	assert.equal(bytes, input.byteLength);
	assert.equal(calls.length, 1);
	assert.equal(calls[0]!.opts?.user, "root");
});

test("writeGuestFile encodes strings as UTF-8 and can skip parent creation", async () => {
	let input: Uint8Array | string | undefined;
	const { vm } = fakeExec((call) => {
		input = call.opts?.input;
		assert.deepEqual(call.args, ["-c", 'cat > "$2"', "unkernel-write-file", "/tmp", "/tmp/utf8.txt"]);
		return { stdout: "", stderr: "", exitCode: 0, signal: null };
	});
	assert.equal(await writeGuestFile(vm, "/tmp/utf8.txt", "héllo\n", { mkdirs: false }), 7);
	assert.ok(input instanceof Uint8Array);
	assert.deepEqual([...input], [...new TextEncoder().encode("héllo\n")]);
});

test("writeGuestFile reports a guest command failure", async () => {
	const { vm } = fakeExec(() => ({ stdout: "", stderr: "cat: write error: No space left on device\n", exitCode: 1, signal: null }));
	const error = await writeGuestFile(vm, "/data/full", new Uint8Array(1)).catch((e) => e);
	assert.ok(error instanceof GuestFileError);
	assert.equal(error.exitCode, 1);
	assert.match(error.message, /No space left/);
});

test("readGuestFile returns stdout bytes unchanged", async () => {
	const data = new Uint8Array([0, 1, 2, 0xff, 0xfe, 10]);
	const { vm, calls } = fakeExec((call) => {
		assert.equal(call.file, "cat");
		assert.deepEqual(call.args, ["/data/out.bin"]);
		assert.equal(call.opts?.encoding, "buffer");
		return { stdout: data, stderr: new Uint8Array(), exitCode: 0, signal: null };
	});
	assert.equal(await readGuestFile(vm, "/data/out.bin", { maxBuffer: 1024 }), data);
	assert.equal(calls.length, 1);
	assert.equal(calls[0]!.opts?.maxBuffer, 1024);
});

test("readGuestFile decodes stderr in its failure", async () => {
	const { vm } = fakeExec(() => ({ stdout: new Uint8Array(), stderr: new TextEncoder().encode("cat: /missing: No such file or directory\n"), exitCode: 1, signal: null }));
	const error = await readGuestFile(vm, "/missing").catch((e) => e);
	assert.ok(error instanceof GuestFileError);
	assert.match(error.message, /No such file/);
});

test("guest paths must be absolute files", async () => {
	const { vm, calls } = fakeExec(() => ({ stdout: "", stderr: "", exitCode: 0, signal: null }));
	await assert.rejects(writeGuestFile(vm, "relative", "x"), /not absolute/);
	await assert.rejects(writeGuestFile(vm, "/", "x"), /root directory/);
	await assert.rejects(writeGuestFile(vm, "/dir/", "x"), /names a directory/);
	await assert.rejects(readGuestFile(vm, "/bad\0path"), /NUL/);
	assert.equal(calls.length, 0);
});

test("Node upload and download helpers copy local files", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-guest-files-"));
	try {
		const local = path.join(dir, "input.bin");
		const data = new Uint8Array([9, 8, 7, 0, 255]);
		writeFileSync(local, data);
		let uploaded: Uint8Array | string | undefined;
		const up = fakeExec((call) => {
			uploaded = call.opts?.input;
			return { stdout: "", stderr: "", exitCode: 0, signal: null };
		});
		assert.equal(await uploadGuestFile(up.vm, local, "/data/input.bin"), data.byteLength);
		assert.deepEqual([...uploaded as Uint8Array], [...data]);

		const down = fakeExec(() => ({ stdout: data, stderr: new Uint8Array(), exitCode: 0, signal: null }));
		const out = path.join(dir, "nested", "output.bin");
		assert.equal(await downloadGuestFile(down.vm, "/data/input.bin", out), data.byteLength);
		assert.deepEqual([...readFileSync(out)], [...data]);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

type SpawnCall = { file: string; args: readonly string[] | undefined; opts: PipeOptions };
type SpawnState = {
	input: (Uint8Array | string)[];
	inputClosed: boolean;
	kills: string[];
};

function fakeSpawn(run?: (call: SpawnCall, state: SpawnState) => {
	stdout?: Uint8Array[];
	stderr?: Uint8Array;
	exitCode?: number;
	stdinError?: unknown;
}): { vm: GuestFileSpawner; calls: SpawnCall[]; state: SpawnState } {
	const calls: SpawnCall[] = [];
	const state: SpawnState = { input: [], inputClosed: false, kills: [] };
	const vm = {
		spawn: async (file: string, args?: readonly string[], opts?: PipeOptions) => {
			const call = { file, args, opts: opts! };
			calls.push(call);
			const behavior = run?.(call, state) ?? {};
			const stdinError = behavior.stdinError;
			const stdin = new WritableStream<Uint8Array | string>({
				write(chunk) {
					if (stdinError) throw stdinError;
					state.input.push(chunk);
				},
				close() {
					state.inputClosed = true;
				},
			});
			const stdout = new ReadableStream<Uint8Array>({
				start(c) {
					for (const chunk of behavior.stdout ?? []) c.enqueue(chunk);
					c.close();
				},
			});
			const err = behavior.stderr ?? new Uint8Array();
			const stderr = new ReadableStream<Uint8Array>({
				start(c) {
					if (err.length) c.enqueue(err);
					c.close();
				},
			});
			const p = {
				pid: 123,
				exitCode: null,
				version: 1,
				features: 0,
				stdin,
				stdout,
				stderr,
				kill(signal = "SIGTERM") {
					state.kills.push(signal);
				},
				close: async () => {},
				ended: Promise.resolve({ type: "exit", code: behavior.exitCode ?? 0 }),
			} as unknown as Subprocess;
			return p;
		},
	} as GuestFileSpawner;
	return { vm, calls, state };
}

async function* byteChunks(chunks: Uint8Array[]): AsyncIterable<Uint8Array> {
	for (const chunk of chunks) yield chunk;
}

function concatBytes(chunks: readonly (Uint8Array | string)[]): Uint8Array {
	const bytes = chunks.map((chunk) => typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk);
	const out = new Uint8Array(bytes.reduce((n, chunk) => n + chunk.length, 0));
	let at = 0;
	for (const chunk of bytes) {
		out.set(chunk, at);
		at += chunk.length;
	}
	return out;
}

test("writeGuestFileStream streams chunks through stdin with an atomic guest rename", async () => {
	const chunks = [Uint8Array.of(0, 1, 2), Uint8Array.of(0xff, 0xfe, 10)];
	const { vm, calls, state } = fakeSpawn();
	const bytes = await writeGuestFileStream(vm, "/data/nested/blob.bin", byteChunks(chunks), { mode: 0o600, user: "root" });
	assert.equal(bytes, 6);
	assert.equal(calls.length, 1);
	assert.equal(calls[0]!.file, "sh");
	assert.equal(calls[0]!.opts.pty, false);
	assert.equal(calls[0]!.opts.user, "root");
	assert.deepEqual(calls[0]!.args?.slice(2), ["unkernel-stream-write-file", "/data/nested", "/data/nested/blob.bin", "600"]);
	const script = calls[0]!.args?.[1] as string;
	assert.match(script, /mkdir -p/);
	assert.match(script, /trap 'rm -f "\$tmp"' EXIT/);
	assert.match(script, /cat > "\$tmp"/);
	assert.match(script, /chmod "\$3" "\$tmp"/);
	assert.match(script, /mv -f "\$tmp" "\$2"/);
	assert.deepEqual(concatBytes(state.input), concatBytes(chunks));
	assert.equal(state.inputClosed, true);
});

test("writeGuestFileStream accepts a web ReadableStream", async () => {
	const data = Uint8Array.of(9, 8, 7, 6);
	const input = new ReadableStream<Uint8Array>({
		start(c) {
			c.enqueue(data.subarray(0, 2));
			c.enqueue(data.subarray(2));
			c.close();
		},
	});
	const { vm, state } = fakeSpawn();
	assert.equal(await writeGuestFileStream(vm, "/data/web.bin", input), 4);
	assert.deepEqual(concatBytes(state.input), data);
});

test("writeGuestFileStream reports guest failure and propagates input failure", async () => {
	const failure = new TextEncoder().encode("cat: write error: No space left on device\n");
	const full = fakeSpawn(() => ({ stderr: failure, exitCode: 1 }));
	await assert.rejects(writeGuestFileStream(full.vm, "/data/full", byteChunks([Uint8Array.of(1)])), (e: unknown) => e instanceof GuestFileError && /No space left/.test(e.message));

	const inputError = new Error("host input failed");
	async function* failing(): AsyncIterable<Uint8Array> {
		yield Uint8Array.of(1);
		throw inputError;
	}
	const broken = fakeSpawn();
	await assert.rejects(writeGuestFileStream(broken.vm, "/data/broken", failing()), inputError);
	assert.ok(broken.state.kills.includes("KILL"));
});

test("readGuestFileStream forwards output chunks with backpressure", async () => {
	const chunks = [Uint8Array.of(0, 1, 2), Uint8Array.of(0xff, 0xfe, 10)];
	const { vm, calls, state } = fakeSpawn(() => ({ stdout: chunks }));
	const got: Uint8Array[] = [];
	const bytes = await readGuestFileStream(vm, "/data/out.bin", async (chunk) => {
		await new Promise((resolve) => setTimeout(resolve, 0));
		got.push(chunk);
	});
	assert.equal(bytes, 6);
	assert.deepEqual(calls[0], { file: "cat", args: ["/data/out.bin"], opts: { pty: false } });
	assert.deepEqual(got, chunks);
	assert.equal(state.inputClosed, true);
});

test("readGuestFileStream reports guest failure and propagates sink failure", async () => {
	const failure = new TextEncoder().encode("cat: /missing: No such file or directory\n");
	const missing = fakeSpawn(() => ({ stderr: failure, exitCode: 1 }));
	await assert.rejects(readGuestFileStream(missing.vm, "/missing", () => {}), (e: unknown) => e instanceof GuestFileError && /No such file/.test(e.message));

	const sinkError = new Error("local disk failed");
	const broken = fakeSpawn(() => ({ stdout: [Uint8Array.of(1, 2, 3)] }));
	await assert.rejects(readGuestFileStream(broken.vm, "/data/out", () => {
		throw sinkError;
	}), sinkError);
	assert.ok(broken.state.kills.includes("KILL"));
});

test("Node streaming upload and download helpers copy large files without buffering them whole", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-guest-file-streams-"));
	try {
		const data = new Uint8Array(256 * 1024);
		for (let i = 0; i < data.length; i++) data[i] = (i * 31) & 0xff;
		const local = path.join(dir, "input.bin");
		writeFileSync(local, data);
		const up = fakeSpawn();
		assert.equal(await uploadGuestFileStream(up.vm, local, "/data/input.bin"), data.length);
		assert.deepEqual(concatBytes(up.state.input), data);

		const halves = [data.subarray(0, 100_000), data.subarray(100_000)];
		const down = fakeSpawn(() => ({ stdout: halves }));
		const out = path.join(dir, "nested", "output.bin");
		assert.equal(await downloadGuestFileStream(down.vm, "/data/input.bin", out), data.length);
		assert.deepEqual(new Uint8Array(readFileSync(out)), data);

		const failure = new TextEncoder().encode("cat: read error\n");
		const failed = fakeSpawn(() => ({ stdout: [data.subarray(0, 10)], stderr: failure, exitCode: 1 }));
		const rejected = path.join(dir, "rejected.bin");
		await assert.rejects(downloadGuestFileStream(failed.vm, "/data/bad.bin", rejected), GuestFileError);
		assert.equal(fs.existsSync(rejected), false);
		assert.equal(fs.readdirSync(dir).some((f) => f.includes("rejected.bin.tmp-")), false);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
