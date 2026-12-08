// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Guest-file transfer helpers with a fake exec transport. These tests pin
// the command shape, byte preservation and failure behavior; the real-kernel
// matrix exercises exec() itself.
//
//   node --test test/guest-files.test.ts

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { GuestFileError, readGuestFile, writeGuestFile, type GuestFileExecutor } from "../js/core/guest-files.ts";
import { downloadGuestFile, uploadGuestFile } from "../js/node/guest-files.ts";
import type { ExecOptions, ExecResult } from "../js/core/tty.ts";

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
