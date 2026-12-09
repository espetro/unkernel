// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// HostJobPump overhead microbenchmark. The jobs themselves are empty; this
// measures only token registration, needed()/pump() dispatch and completion.
//
//   node test/host-jobs-bench.ts

import { HostJobPump } from "../js/core/host-jobs.ts";

const ROUNDS = 200;
const BATCH = 256;

function median(values: number[]): number {
	const sorted = values.slice().sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function now(): bigint {
	return process.hrtime.bigint();
}

function msSince(start: bigint): number {
	return Number(now() - start) / 1e6;
}

const sequential: number[] = [];
for (let round = 0; round < ROUNDS; round++) {
	const pump = new HostJobPump();
	const start = now();
	const result = pump.submit(() => 1);
	await pump.needed();
	await pump.pump();
	if (await result !== 1) throw new Error("bad sequential job result");
	sequential.push(msSince(start) * 1000);
}

const batched: number[] = [];
for (let round = 0; round < ROUNDS; round++) {
	const pump = new HostJobPump();
	const start = now();
	const results = Array.from({ length: BATCH }, (_, i) => pump.submit(() => i));
	await pump.needed();
	await pump.pump();
	const values = await Promise.all(results);
	if (values[BATCH - 1] !== BATCH - 1) throw new Error("bad batched job result");
	batched.push(msSince(start) * 1000 / BATCH);
}

console.log(JSON.stringify({
	jobsPerBatch: BATCH,
	rounds: ROUNDS,
	sequentialNeededPumpMedianUs: Number(median(sequential).toFixed(3)),
	batchedPerJobMedianUs: Number(median(batched).toFixed(3)),
}, null, 2));
