// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Benchmark of the owner/worker NetBackend proxy (core/net-proxy.ts) over a
// real node:worker_threads channel: one echo write/read round trip. Prints
// latency and proxy messages per round trip.
//
//   node test/net-proxy-bench.ts [--quick]
import { Worker } from "node:worker_threads";
import { remoteNetBackend, type NetProxyEvent } from "../js/core/net-proxy.ts";
import type { NetConnection } from "../js/core/net.ts";

const quick = process.argv.includes("--quick");
const iterations = quick ? 200 : 1000;
const worker = new Worker(new URL("./net-proxy-bench-worker.ts", import.meta.url));
let commands = 0, events = 0;
let remote!: ReturnType<typeof remoteNetBackend>;
worker.on("message", (event: NetProxyEvent) => {
	events++;
	remote.handle(event);
});
remote = remoteNetBackend((command, transfer) => {
	commands++;
	worker.postMessage(command, transfer);
});

// Measure on one established connection; every write is echoed as one message.
const measure = async (bytes: number): Promise<void> => {
	const data = new Uint8Array(bytes);
	for (let i = 0; i < bytes; i++) data[i] = i & 255;
	let waitResolve: () => void = () => {};
	let waiting: Promise<void>;
	let received = 0;
	const measured = await new Promise<NetConnection>((resolve) => {
		const c = remote.connect({ host: "10.77.0.5", port: 81 }, {
			onConnect: () => resolve(c),
			onData: (d) => {
				received += d.length;
				if (received === data.length) waitResolve();
			},
			onEnd() {}, onDrain() {}, onClose() {},
		});
	});
	for (let i = 0; i < 20; i++) {
		received = 0;
		waiting = new Promise((r) => { waitResolve = r; });
		measured.write(data);
		await waiting;
	}
	const c0 = commands, e0 = events;
	const t0 = performance.now();
	for (let i = 0; i < iterations; i++) {
		received = 0;
		waiting = new Promise((r) => { waitResolve = r; });
		measured.write(data);
		await waiting;
	}
	const ms = performance.now() - t0;
	// Let the final coalesced acknowledgements and write-buffer reports cross.
	await new Promise((r) => setTimeout(r, 20));
	const c1 = commands, e1 = events;
	console.log(`${bytes} B echo: ${(ms * 1000 / iterations).toFixed(1)} µs/round trip, ${((c1 - c0) / iterations).toFixed(2)} commands + ${((e1 - e0) / iterations).toFixed(2)} events`);
	measured.destroy();
};

try {
	await measure(1024);
	await measure(64 * 1024);
	await measure(256 * 1024);
} finally {
	remote.shutdown();
	await worker.terminate();
}
