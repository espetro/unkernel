// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Loopback cost of the local Wisp server against a direct TCP echo socket.
// Not part of the test matrix; run: node test/wisp-server-bench.ts
import net, { createServer, type AddressInfo } from "node:net";
import { wispBackend, type WispBackend } from "../js/core/net-wisp.ts";
import { startWispServer } from "../js/node/wisp-server.ts";

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

const echo = createServer((socket) => socket.on("data", (data) => socket.write(data)));
await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
const port = (echo.address() as AddressInfo).port;
const server = await startWispServer({ token: "bench-token" });
const backend: WispBackend = wispBackend(server.url);

// Direct client.
const sock = net.connect({ host: "127.0.0.1", port, noDelay: true });
await new Promise<void>((resolve) => sock.once("connect", resolve));
// Wisp client.
let connected = false;
let wispWrite!: (data: Uint8Array) => void;
let onWispData: (data: Uint8Array) => void = () => {};
const conn = backend.connect({ host: "127.0.0.1", port }, {
	onConnect() { connected = true; },
	onEnd() {},
	onDrain() {},
	onData(data) { onWispData(data); },
	onClose() {},
});
while (!connected) await new Promise((resolve) => setTimeout(resolve, 1));
wispWrite = (data) => conn.write(data);

function makeReader(register: (onData: (data: Uint8Array) => void) => void) {
	let buffered: Uint8Array[] = [], bytes = 0;
	let wait: { total: number; resolve: () => void } | undefined;
	register((data) => {
		buffered.push(data);
		bytes += data.length;
		if (wait && bytes >= wait.total) {
			const resolve = wait.resolve;
			wait = undefined;
			resolve();
		}
	});
	return async (n: number) => {
		if (bytes < n) await new Promise<void>((resolve) => { wait = { total: n, resolve }; });
		let left = n;
		while (left) {
			const first = buffered[0]!;
			if (first.length <= left) {
				left -= first.length;
				bytes -= first.length;
				buffered.shift();
			} else {
				buffered[0] = first.subarray(left);
				bytes -= left;
				left = 0;
			}
		}
	};
}
const directRead = makeReader((onData) => sock.on("data", onData));
const wispRead = makeReader((onData) => { onWispData = onData; });

const payload = new Uint8Array(1024).map((_, i) => i & 255);
const latDirect: number[] = [], latWisp: number[] = [];
for (let i = 0; i < 80; i++) {
	let t = performance.now();
	sock.write(payload);
	await directRead(payload.length);
	latDirect.push(performance.now() - t);
	t = performance.now();
	wispWrite(payload);
	await wispRead(payload.length);
	latWisp.push(performance.now() - t);
}

async function throughput(write: (data: Uint8Array) => void, read: (n: number) => Promise<void>, bytes: number): Promise<number> {
	const chunk = new Uint8Array(64 * 1024).map((_, i) => i & 255);
	const t = performance.now();
	for (let at = 0; at < bytes; at += chunk.length) write(chunk.subarray(0, Math.min(chunk.length, bytes - at)));
	await read(bytes);
	return performance.now() - t;
}
const thrDirect: number[] = [], thrWisp: number[] = [];
for (let i = 0; i < 3; i++) {
	thrDirect.push(await throughput((d) => sock.write(d), directRead, 8 * 1024 * 1024));
	thrWisp.push(await throughput(wispWrite, wispRead, 8 * 1024 * 1024));
}

console.log(`local Wisp server loopback, ${new Date().toISOString().slice(0, 10)}`);
console.log(`1 KiB echo round trip median: direct ${median(latDirect).toFixed(3)} ms; through Wisp ${median(latWisp).toFixed(3)} ms`);
console.log(`8 MiB echo median: direct ${median(thrDirect).toFixed(1)} ms; through Wisp ${median(thrWisp).toFixed(1)} ms`);
conn.destroy();
backend.close();
sock.destroy();
await server.close();
echo.close();
