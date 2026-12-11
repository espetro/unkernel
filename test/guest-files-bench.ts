// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-side overhead of the guest-file helpers with the transport cost
// removed (an immediately resolving fake exec). This is not guest transfer
// throughput; it checks that the SDK convenience layer adds no codec or
// polling cost of its own.
//
//   node test/guest-files-bench.ts

import { readGuestFile, writeGuestFile, type GuestFileExecutor } from "../js/core/guest-files.ts";
import type { ExecOptions } from "../js/core/tty.ts";

const ROUNDS = 1000;
const DATA = new Uint8Array(64 * 1024);
for (let i = 0; i < DATA.length; i++) DATA[i] = i & 0xff;

const vm = {
	exec: async (_file: string, _args?: readonly string[], opts?: ExecOptions) => opts?.encoding === "buffer"
		? { stdout: DATA, stderr: new Uint8Array(), exitCode: 0, signal: null }
		: { stdout: "", stderr: "", exitCode: 0, signal: null },
} as unknown as GuestFileExecutor;

async function time(rounds: number, fn: () => Promise<unknown>): Promise<number> {
	const batches = 20, batch = Math.ceil(rounds / batches);
	const times: number[] = [];
	for (let i = 0; i < batches; i++) {
		const t = process.hrtime.bigint();
		for (let j = 0; j < batch; j++) await fn();
		times.push(Number(process.hrtime.bigint() - t) / batch / 1e6);
	}
	times.sort((a, b) => a - b);
	return times[Math.floor(times.length / 2)]!;
}

let sink = 0;
const rawWrite = await time(ROUNDS, async () => {
	const r = await vm.exec("sh", ["-c", 'mkdir -p "$1" && cat > "$2"', "bench", "/data", "/data/blob"], { input: DATA });
	sink += r.exitCode ?? 0;
});
const helperWrite = await time(ROUNDS, async () => {
	sink += await writeGuestFile(vm, "/data/blob", DATA);
});
const rawRead = await time(ROUNDS, async () => {
	const r = await vm.exec("cat", ["/data/blob"], { encoding: "buffer" });
	sink += r.stdout.length;
});
const helperRead = await time(ROUNDS, async () => {
	sink += (await readGuestFile(vm, "/data/blob")).byteLength;
});
if (!sink) throw new Error("benchmark sink was not used");

console.log(`${ROUNDS} fake-transport round(s), 64 KiB payload, ${new Date().toISOString().slice(0, 10)}`);
console.log(`raw exec write/read median ${(rawWrite * 1000).toFixed(1)}/${(rawRead * 1000).toFixed(1)} µs`);
console.log(`helper write/read median ${(helperWrite * 1000).toFixed(1)}/${(helperRead * 1000).toFixed(1)} µs`);
console.log(`helper overhead write/read ${((helperWrite - rawWrite) * 1000).toFixed(1)}/${((helperRead - rawRead) * 1000).toFixed(1)} µs per call`);
