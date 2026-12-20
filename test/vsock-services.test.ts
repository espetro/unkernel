// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Snapshot-aware host services on vsock: a quiet echo connection is adopted
// across restore without a new handshake, while missing/version-mismatched
// services, busy service state, malformed state and late worker packets fail
// explicitly.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const spec = process.env.UNKERNEL_DIST ? "unkernel" : "../js/node.ts";
const sdk: typeof import("../js/node.ts") = await import(spec);
const kernelFile = fileURLToPath(sdk.bundledKernelUrl);
const kernelBytes = readFileSync(kernelFile);
const kernelHasVsock = WebAssembly.Module.imports(await WebAssembly.compile(kernelBytes)).some((i) => i.name === "wasm_driver_vsock_init");
const kernel = await sdk.loadKernelModule(kernelBytes);

type VsockConnection = import("../js/node.ts").VsockConnection;
type VsockConnSnapshot = import("../js/node.ts").VsockConnSnapshot;
type VsockListener = import("../js/node.ts").VsockListener;
type VsockSnapshotService = import("../js/node.ts").VsockSnapshotService;
type VsockSnapshotServiceContext = import("../js/node.ts").VsockSnapshotServiceContext;

class EchoService implements VsockSnapshotService {
	readonly name = "echo";
	readonly version: number;
	readonly port: number;
	listener: VsockListener | undefined;
	ctx: VsockSnapshotServiceContext | undefined;
	conns = new Set<VsockConnection>();
	writers = new Map<VsockConnection, WritableStreamDefaultWriter<Uint8Array | string>>();
	inFlight = 0;
	count = 0;
	adopted = 0;
	forceBusy = "";
	pauses = 0;
	resumes = 0;
	events: string[] = [];

	constructor(port = 6100, version = 1) {
		this.port = port;
		this.version = version;
	}

	async start(ctx: VsockSnapshotServiceContext, state?: unknown): Promise<void> {
		this.ctx = ctx;
		this.listener = ctx.vsock.listen(this.port, (conn) => this.serve(conn));
		const saved = state as { connections?: VsockConnSnapshot[]; count?: unknown } | undefined;
		if (saved?.count !== undefined) {
			if (!Number.isInteger(saved.count) || (saved.count as number) < 0) throw new Error("count state must be a non-negative integer");
			this.count = saved.count as number;
		}
		for (const connState of saved?.connections ?? []) {
			const conn = ctx.adoptConnection(connState);
			this.adopted++;
			this.serve(conn);
		}
	}

	serve(conn: VsockConnection): void {
		if (this.conns.has(conn)) return;
		this.conns.add(conn);
		void (async () => {
			const reader = conn.readable.getReader();
			const writer = conn.writable.getWriter();
			this.writers.set(conn, writer);
			try {
				for (;;) {
					const next = await reader.read();
					if (next.done) break;
					this.inFlight++;
					try {
						if (new TextDecoder().decode(next.value).trim() === "inc") {
							this.count++;
							await writer.write(`count=${this.count}\n`);
						} else {
							await writer.write(next.value);
						}
					} finally {
						this.inFlight--;
					}
				}
			} catch {
				// A reset is the end of the connection.
			} finally {
				try { reader.releaseLock(); } catch {}
				try { writer.releaseLock(); } catch {}
				this.writers.delete(conn);
				this.conns.delete(conn);
			}
		})();
	}

	snapshotPause(): void {
		this.pauses++;
		this.events.push("pause");
	}

	snapshotResume(): void {
		this.resumes++;
		this.events.push("resume");
	}

	busy(): string | undefined {
		this.events.push("busy");
		if (this.forceBusy) return this.forceBusy;
		if (this.inFlight) return `${this.inFlight} echo replies in flight`;
		return undefined;
	}

	save(): unknown {
		this.events.push("save");
		if (!this.ctx) throw new Error("not started");
		const connections: VsockConnSnapshot[] = [];
		for (const conn of this.conns) {
			const saved = this.ctx.saveConnection(conn);
			if (typeof saved === "string") throw new Error(`connection ${conn.remotePort}: ${saved}`);
			connections.push(saved);
		}
		return { connections, count: this.count };
	}

	close(): void {
		this.listener?.close();
		for (const conn of this.conns) conn.reset();
		this.conns.clear();
		this.writers.clear();
	}
}

/** Fault injection: a service that violates the quiesce contract inside busy(). */
class LateWriteService extends EchoService {
	late = false;

	override busy(): string | undefined {
		const writer = [...this.writers.values()][0];
		if (writer && !this.late) {
			this.late = true;
			void writer.write("late").catch(() => {});
		}
		return super.busy();
	}
}

function watch(vm: { onOutput(listener: (bytes: Uint8Array) => void): () => void }) {
	let text = "";
	const decoder = new TextDecoder();
	vm.onOutput((bytes) => { text += decoder.decode(bytes); });
	return {
		text: () => text,
		async wait(re: RegExp, timeoutMs = 20000): Promise<string> {
			const end = performance.now() + timeoutMs;
			while (!re.test(text)) {
				if (performance.now() > end) throw new Error(`timed out waiting for ${re}; output: ${text.slice(-1200)}`);
				await new Promise((resolve) => setTimeout(resolve, 20));
			}
			return text;
		},
	};
}

const connectScript = "rm -f /tmp/vin /tmp/vout /tmp/verr; mkfifo /tmp/vin; " +
	"kwbox vsock connect 6100 </tmp/vin >/tmp/vout 2>/tmp/verr & echo VSPID:$!; " +
	"exec 3>/tmp/vin; echo ping >&3; " +
	"i=0; while ! grep -q '^ping$' /tmp/vout 2>/dev/null && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; " +
	"echo GOT:$(cat /tmp/vout 2>/dev/null)\n";

for (const worker of [false, true]) {
	test(`snapshot-aware vsock service: a quiet echo connection survives restore (${worker ? "worker" : "inline"})`, {
		skip: !kernelHasVsock && "the kernel under test has no kwvsock",
	}, async (t) => {
		const service = new EchoService();
		const vm = await sdk.createKernel({ kernel, memoryMiB: 128, worker, vsockServices: [service], log: () => {} });
		t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
		const out = watch(vm);
		vm.write(connectScript);
		await out.wait(/GOT:ping/);
		assert.equal(service.adopted, 0);

		const packed = sdk.decodeSnapshot(sdk.encodeSnapshot(await vm.snapshot({ stop: true })));
		assert.equal(service.pauses, service.resumes);
		assert.ok(service.pauses > 0);
		assert.ok(service.events.indexOf("pause") < service.events.indexOf("busy"));
		assert.ok(service.events.indexOf("busy") < service.events.indexOf("save"));
		assert.ok(service.events.indexOf("save") < service.events.lastIndexOf("resume"));
		const services = packed.devices.vsock?.services;
		assert.equal(services?.length, 1);
		assert.equal(services?.[0]?.name, "echo");
		assert.equal(services?.[0]?.version, 1);
		assert.equal(((services?.[0]?.state as { connections?: unknown[] } | undefined)?.connections ?? []).length, 1);

		const restoredService = new EchoService();
		const restored = await sdk.createKernel({ kernel, memoryMiB: 128, worker, restore: packed, vsockServices: [restoredService], log: () => {} });
		t.after(() => { void restored.stop({ code: 0, reason: "test done" }).catch(() => {}); });
		const out2 = watch(restored);
		restored.write("echo after >&3; i=0; while ! grep -q '^after$' /tmp/vout 2>/dev/null && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; echo GOT2:$(cat /tmp/vout 2>/dev/null)\n");
		await out2.wait(/GOT2:ping\s*after/);
		assert.equal(restoredService.adopted, 1);

		await assert.rejects(
			sdk.createKernel({ kernel, memoryMiB: 128, worker, restore: packed, log: () => {} }),
			/host service echo is missing/,
		);
		await assert.rejects(
			sdk.createKernel({ kernel, memoryMiB: 128, worker, restore: packed, vsockServices: [new EchoService(6100, 2)], log: () => {} }),
			/host service echo is version 2, the snapshot has 1/,
		);
	});
}

test("snapshot-aware vsock service: busy state rejects a snapshot before restore", {
	skip: !kernelHasVsock && "the kernel under test has no kwvsock",
}, async (t) => {
	const service = new EchoService(6101);
	service.forceBusy = "a request is in flight";
	const vm = await sdk.createKernel({ kernel, memoryMiB: 128, vsockServices: [service], log: () => {} });
	t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	await assert.rejects(vm.snapshot(), /host service echo: a request is in flight/);
	assert.equal(service.pauses, service.resumes);
	assert.ok(service.pauses > 0);
});

for (const worker of [false, true]) {
	test(`snapshot-aware vsock service: non-JSON state rejects and the kernel resumes (${worker ? "worker" : "inline"})`, {
		skip: !kernelHasVsock && "the kernel under test has no kwvsock",
	}, async (t) => {
		const service = new EchoService(6102 + (worker ? 1 : 0));
		service.save = () => ({ bad: Infinity });
		const vm = await sdk.createKernel({ kernel, memoryMiB: 128, worker, vsockServices: [service], log: () => {} });
		t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
		const out = watch(vm);
		await assert.rejects(vm.snapshot(), /state.bad is not finite JSON/);
		vm.write("echo ALIVE\n");
		await out.wait(/ALIVE/);
		assert.equal(service.pauses, service.resumes);
		assert.ok(service.pauses > 0);
	});
}

test("snapshot-aware vsock service: worker mode rejects a late packet on a kept connection", {
	skip: !kernelHasVsock && "the kernel under test has no kwvsock",
}, async (t) => {
	const service = new LateWriteService(6104);
	const vm = await sdk.createKernel({ kernel, memoryMiB: 128, worker: true, vsockServices: [service], log: () => {} });
	t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	const out = watch(vm);
	vm.write(connectScript.replace("connect 6100", "connect 6104"));
	await out.wait(/GOT:ping/);
	await assert.rejects(vm.snapshot(), /host services: 1 vsock packet is on the way to the guest/);
	vm.write("echo ALIVE\n");
	await out.wait(/ALIVE/);
	assert.equal(service.pauses, service.resumes);
});

for (const worker of [false, true]) {
	test(`snapshot-aware vsock service: JSON control state survives restore (${worker ? "worker" : "inline"})`, {
		skip: !kernelHasVsock && "the kernel under test has no kwvsock",
	}, async (t) => {
		const service = new EchoService(6106);
		const vm = await sdk.createKernel({ kernel, memoryMiB: 128, worker, vsockServices: [service], log: () => {} });
		t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
		const out = watch(vm);
		vm.write(connectScript.replace("connect 6100", "connect 6106"));
		await out.wait(/GOT:ping/);
		vm.write("echo inc >&3; i=0; while ! grep -q '^count=1$' /tmp/vout 2>/dev/null && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; echo COUNT1:$(cat /tmp/vout 2>/dev/null | tail -1)\n");
		await out.wait(/COUNT1:count=1/);

		const packed = sdk.decodeSnapshot(sdk.encodeSnapshot(await vm.snapshot({ stop: true })));
		const state = packed.devices.vsock?.services?.[0]?.state as { count?: unknown } | undefined;
		assert.equal(state?.count, 1);

		const restoredService = new EchoService(6106);
		const restored = await sdk.createKernel({ kernel, memoryMiB: 128, worker, restore: packed, vsockServices: [restoredService], log: () => {} });
		t.after(() => { void restored.stop({ code: 0, reason: "test done" }).catch(() => {}); });
		const out2 = watch(restored);
		restored.write("echo inc >&3; i=0; while ! grep -q '^count=2$' /tmp/vout 2>/dev/null && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; echo COUNT2:$(cat /tmp/vout 2>/dev/null | tail -1)\n");
		await out2.wait(/COUNT2:count=2/);
		assert.equal(restoredService.count, 2);
		assert.equal(restoredService.adopted, 1);
	});
}


test("snapshot-aware vsock service: two restores keep independent echo sessions", {
	skip: !kernelHasVsock && "the kernel under test has no kwvsock",
}, async (t) => {
	const service = new EchoService(6105);
	const vm = await sdk.createKernel({ kernel, memoryMiB: 128, vsockServices: [service], log: () => {} });
	t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	const out = watch(vm);
	vm.write(connectScript.replace("connect 6100", "connect 6105"));
	await out.wait(/GOT:ping/);
	const packed = sdk.decodeSnapshot(sdk.encodeSnapshot(await vm.snapshot({ stop: true })));

	const serviceA = new EchoService(6105);
	const serviceB = new EchoService(6105);
	const restoredA = await sdk.createKernel({ kernel, memoryMiB: 128, restore: packed, vsockServices: [serviceA], log: () => {} });
	const restoredB = await sdk.createKernel({ kernel, memoryMiB: 128, restore: packed, vsockServices: [serviceB], log: () => {} });
	t.after(() => { void restoredA.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	t.after(() => { void restoredB.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	const outA = watch(restoredA), outB = watch(restoredB);
	const script = (word: string) => `echo ${word} >&3; i=0; while ! grep -q '^${word}$' /tmp/vout 2>/dev/null && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; echo DONE-${word}\n`;
	restoredA.write(script("alpha"));
	restoredB.write(script("beta"));
	await outA.wait(/DONE-alpha/);
	await outB.wait(/DONE-beta/);
	assert.equal(serviceA.adopted, 1);
	assert.equal(serviceB.adopted, 1);
	assert.doesNotMatch(outA.text(), /DONE-beta/);
	assert.doesNotMatch(outB.text(), /DONE-alpha/);
});
