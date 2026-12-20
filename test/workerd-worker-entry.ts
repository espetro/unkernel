// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The worker side of test/workerd-probe.ts. That probe bundles this entry with
// esbuild and serves it with workerd; ./unkernel.wasm stays external because
// workerd imports it as a statically declared wasm module.

// @ts-expect-error workerd resolves this statically declared wasm module; esbuild leaves it external.
import kernelModule from "./unkernel.wasm";
import { createKernelOn } from "../js/core/create-kernel.ts";
import { decodeSnapshot, encodeSnapshot } from "../js/core/snapshot.ts";
import type { CreateKernelOptions, Platform } from "../js/core/instance.ts";

const COMPILE_PROBE = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0,
	7, 5, 1, 1, 102, 0, 0, 10, 4, 1, 2, 0, 11]);

const platform: Platform = {
	defaultKernel: () => kernelModule,
	defaultMemoryMiB: () => 128,
	whyNoCpus: () => ({ reason: "unsupported", message: "workerd invocation probe: no CPU thread platform" }),
};

type VM = Awaited<ReturnType<typeof createKernelOn>>;
let vmPromise: Promise<VM> | undefined;
type OutputState = { text: string };
const sharedOutput: OutputState = { text: "" };
let bootWait: Promise<number> | undefined;
let invocationSnapshot: Uint8Array | undefined;
const decoder = new TextDecoder();

function appendOutput(vm: VM | undefined, state: OutputState, bytes: Uint8Array): boolean {
	const text = decoder.decode(bytes);
	state.text += text;
	if (state.text.length > 30000) state.text = state.text.slice(-30000);
	// BusyBox ash asks for the cursor position before its prompt. A real
	// terminal answers the device-status report; without an answer input can
	// sit behind that query after a restore.
	if (!text.includes("\x1b[6n")) return false;
	if (vm) vm.write("\x1b[1;1R");
	return true;
}

async function createWatchedKernel(opts: CreateKernelOptions, state: OutputState = { text: "" }): Promise<{ vm: VM; output: OutputState }> {
	let vm: VM | undefined;
	let cursorReplyPending = false;
	const created = await createKernelOn(platform, {
		...opts,
		onOutput: (bytes) => {
			const asked = appendOutput(vm, state, bytes);
			if (asked && !vm) cursorReplyPending = true;
		},
	});
	vm = created as VM;
	if (cursorReplyPending) vm.write("\x1b[1;1R");
	return { vm, output: state };
}

async function deflateBytes(bytes: Uint8Array): Promise<Uint8Array> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new CompressionStream("deflate") as unknown as ReadableWritablePair<Uint8Array, Uint8Array>);
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function inflateBytes(bytes: Uint8Array): Promise<Uint8Array> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream("deflate") as unknown as ReadableWritablePair<Uint8Array, Uint8Array>);
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function waitFor(state: OutputState, needle: string, timeoutMs: number): Promise<number> {
	const start = Date.now();
	while (!state.text.includes(needle)) {
		if (Date.now() - start > timeoutMs) throw new Error(`timeout waiting for ${needle}`);
		await new Promise((resolve) => setTimeout(resolve, 20));
	}
	return Date.now() - start;
}

async function boot(vm: VM): Promise<number> {
	if (!bootWait) {
		vm.write("echo boot-$((40+2))\n");
		bootWait = waitFor(sharedOutput, "boot-42", 15000);
	}
	return bootWait;
}

function memoryMiB(url: URL): number {
	const value = Number(url.searchParams.get("memory") ?? 128);
	if (!Number.isInteger(value) || value < 32 || value > 512) throw new Error(`unsupported memoryMiB ${url.searchParams.get("memory")}`);
	return value;
}

function stats(vm: VM): unknown {
	const s = vm.stats();
	return { jit: s.jit, cpus: s.cpus, uptimeMs: Math.round(s.uptimeMs * 1000) / 1000 };
}

async function run(vm: VM, timeoutMs: number): Promise<number> {
	vm.write("echo run-$((40+2))\n");
	return waitFor(sharedOutput, "run-42", timeoutMs);
}

export default {
	async fetch(req: Request, _env: unknown, ctx: { waitUntil?: (p: Promise<unknown>) => void }): Promise<Response> {
		const url = new URL(req.url);
		const path = url.pathname;
		try {
			if (path === "/single") {
				const memory = memoryMiB(url);
				const { vm, output: vmOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, log: () => {} });
				const started = Date.now();
				vm.write("echo single-$((40+2))\n");
				const commandMs = await waitFor(vmOutput, "single-42", 15000);
				const result = { ok: true, mode: "single", ms: Date.now() - started, commandMs, stats: stats(vm), tail: vmOutput.text.slice(-200) };
				await vm.stop().catch(() => {});
				return Response.json(result);
			}
			if (path === "/snapshot") {
				const memory = memoryMiB(url);
				const { vm, output: vmOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, vsock: false, log: () => {} });
				const started = Date.now();
				vm.write("echo snap-$((40+2)) >/tmp/snapstate; echo ready-$((40+2))\n");
				const readyMs = await waitFor(vmOutput, "ready-42", 15000);
				const snapshotStarted = Date.now();
				const encoded = encodeSnapshot(await vm.snapshot());
				const snap = decodeSnapshot(encoded);
				const snapshotMs = Date.now() - snapshotStarted;
				await vm.stop().catch(() => {});
				const restoreStarted = Date.now();
				const { vm: restoredVm, output: restoredOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, vsock: false, restore: snap, log: () => {} });
				const restoreCreateMs = Date.now() - restoreStarted;
				restoredVm.write("cat /tmp/snapstate; echo restored-$((40+2))\n");
				const restoredCommandMs = await waitFor(restoredOutput, "restored-42", 15000);
				const result = {
					ok: true,
					mode: "snapshot",
					ms: Date.now() - started,
					readyMs,
					snapshotMs,
					restoreCreateMs,
					restoredCommandMs,
					snapshotEncodedBytes: encoded.byteLength,
					exactState: restoredOutput.text.includes("snap-42"),
					stats: stats(restoredVm),
					tail: restoredOutput.text.slice(-300),
				};
				await restoredVm.stop().catch(() => {});
				return Response.json(result);
			}
			if (path === "/cpu") {
				const memory = memoryMiB(url);
				const { vm, output: vmOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, log: () => {} });
				const started = Date.now();
				vm.write("echo cpu-ready-$((40+2))\n");
				const readyMs = await waitFor(vmOutput, "cpu-ready-42", 15000);
				vm.write("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo shellbench-$((40+2))\n");
				const shellLoopMs = await waitFor(vmOutput, "shellbench-42", 60000);
				vm.write("dd if=/dev/zero bs=1M count=20 2>/dev/null | sha256sum; echo hashbench-$((40+2))\n");
				const sha25620MiBMs = await waitFor(vmOutput, "hashbench-42", 60000);
				const result = { ok: true, mode: "cpu", ms: Date.now() - started, readyMs, shellLoopMs, sha25620MiBMs, exactHash: vmOutput.text.includes("cd52d81e25f372e6fa4db2c0dfceb59862c1969cab17096da352b34950c973cc"), stats: stats(vm), tail: vmOutput.text.slice(-200) };
				await vm.stop().catch(() => {});
				return Response.json(result);
			}
			if (path === "/state-snapshot") {
				const memory = memoryMiB(url);
				const stateMiB = Number(url.searchParams.get("stateMiB") ?? 0);
				if (!Number.isInteger(stateMiB) || stateMiB < 0 || stateMiB > 12) throw new Error(`unsupported stateMiB ${url.searchParams.get("stateMiB")}`);
				const { vm, output: vmOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, vsock: false, log: () => {} });
				const started = Date.now();
				vm.write(`dd if=/dev/urandom of=/tmp/state bs=1M count=${stateMiB} 2>/dev/null; sha256sum /tmp/state; echo state-ready-$((40+2))\n`);
				const readyMs = await waitFor(vmOutput, "state-ready-42", 30_000);
				const beforeHash = /([0-9a-f]{64})  \/tmp\/state/.exec(vmOutput.text)?.[1] ?? "";
				if (!beforeHash) throw new Error("missing pre-snapshot state hash");
				const snapshotStarted = Date.now();
				const encoded = encodeSnapshot(await vm.snapshot());
				const snapshotMs = Date.now() - snapshotStarted;
				const compressionStarted = Date.now();
				const compressed = await deflateBytes(encoded);
				const compressionMs = Date.now() - compressionStarted;
				await vm.stop().catch(() => {});
				const decompressionStarted = Date.now();
				const inflated = await inflateBytes(compressed);
				const decompressionMs = Date.now() - decompressionStarted;
				const restoreStarted = Date.now();
				const { vm: restoredVm, output: restoredOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, vsock: false, restore: decodeSnapshot(inflated), log: () => {} });
				const restoreCreateMs = Date.now() - restoreStarted;
				restoredVm.write("sha256sum /tmp/state; echo state-restored-$((40+2))\n");
				const restoredCommandMs = await waitFor(restoredOutput, "state-restored-42", 30_000);
				const afterHash = /([0-9a-f]{64})  \/tmp\/state/.exec(restoredOutput.text)?.[1] ?? "";
				const result = {
					ok: true,
					mode: "state-snapshot",
					ms: Date.now() - started,
					stateBytes: stateMiB * 1024 * 1024,
					readyMs,
					snapshotMs,
					compressionMs,
					decompressionMs,
					restoreCreateMs,
					restoredCommandMs,
					encodedBytes: encoded.byteLength,
					compressedBytes: compressed.byteLength,
					exactState: beforeHash === afterHash,
					stats: stats(restoredVm),
					tail: restoredOutput.text.slice(-300),
				};
				await restoredVm.stop().catch(() => {});
				return Response.json(result);
			}
			if (path === "/compile-probe") {
				let syncOk = false;
				let syncError = "";
				let asyncOk = false;
				let asyncError = "";
				try {
					const instance = new WebAssembly.Instance(new WebAssembly.Module(COMPILE_PROBE));
					(instance.exports.f as () => void)();
					syncOk = true;
				} catch (error) {
					syncError = error instanceof Error ? error.message : String(error);
				}
				try {
					const result = await WebAssembly.instantiate(COMPILE_PROBE, {});
					((result as unknown as { instance: WebAssembly.Instance }).instance.exports.f as () => void)();
					asyncOk = true;
				} catch (error) {
					asyncError = error instanceof Error ? error.message : String(error);
				}
				return Response.json({ ok: true, mode: "compile-probe", syncOk, syncError, asyncOk, asyncError });
			}
			if (path === "/snapshot-save") {
				const memory = memoryMiB(url);
				const { vm, output: vmOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memory, vsock: false, log: () => {} });
				const started = Date.now();
				vm.write("echo snap-$((40+2)) >/tmp/snapstate; echo ready-$((40+2))\n");
				const readyMs = await waitFor(vmOutput, "ready-42", 15000);
				const snapshotStarted = Date.now();
				const encoded = encodeSnapshot(await vm.snapshot());
				const snapshotMs = Date.now() - snapshotStarted;
				const compressionStarted = Date.now();
				invocationSnapshot = await deflateBytes(encoded);
				const compressionMs = Date.now() - compressionStarted;
				await vm.stop().catch(() => {});
				return Response.json({ ok: true, mode: "snapshot-save", ms: Date.now() - started, readyMs, snapshotMs, compressionMs, snapshotEncodedBytes: encoded.byteLength, snapshotCompressedBytes: invocationSnapshot.byteLength, stats: stats(vm), tail: vmOutput.text.slice(-200) });
			}
			if (path === "/snapshot-restore") {
				if (!invocationSnapshot) return Response.json({ ok: false, error: "no invocation snapshot", tail: sharedOutput.text.slice(-300) }, { status: 500 });
				const started = Date.now();
				const decompressionStarted = Date.now();
				const encoded = await inflateBytes(invocationSnapshot);
				const decompressionMs = Date.now() - decompressionStarted;
				const restoreStarted = Date.now();
				const { vm: restoredVm, output: restoredOutput } = await createWatchedKernel({ kernel: kernelModule, memoryMiB: memoryMiB(url), vsock: false, restore: decodeSnapshot(encoded), log: () => {} });
				const restoreCreateMs = Date.now() - restoreStarted;
				restoredVm.write("cat /tmp/snapstate; echo restored-$((40+2))\n");
				const restoredCommandMs = await waitFor(restoredOutput, "restored-42", 15000);
				const result = {
					ok: true,
					mode: "snapshot-restore",
					ms: Date.now() - started,
					decompressionMs,
					restoreCreateMs,
					restoredCommandMs,
					exactState: restoredOutput.text.includes("snap-42"),
					stats: stats(restoredVm),
					tail: restoredOutput.text.slice(-300),
				};
				await restoredVm.stop().catch(() => {});
				return Response.json(result);
			}
			if (!vmPromise) {
				vmPromise = createWatchedKernel({ kernel: kernelModule, memoryMiB: memoryMiB(url), log: () => {} }, sharedOutput).then(({ vm }) => vm);
			}
			const vm = await vmPromise;
			if (path === "/boot-inline") {
				const started = Date.now();
				const commandMs = await boot(vm);
				return Response.json({ ok: true, mode: "inline", ms: Date.now() - started, commandMs, stats: stats(vm), tail: sharedOutput.text.slice(-200) });
			}
			if (path === "/boot-nowait") {
				void boot(vm).catch(() => {});
				return Response.json({ ok: true, mode: "nowait", tail: sharedOutput.text.slice(-200) });
			}
			if (path === "/boot-waituntil") {
				const pending = boot(vm);
				ctx.waitUntil?.(pending);
				void pending.catch(() => {});
				return Response.json({ ok: true, mode: "waituntil", tail: sharedOutput.text.slice(-200) });
			}
			if (path === "/boot-keepalive") {
				const pending = (async () => {
					await boot(vm);
					// Keep real tasks in the first invocation, not only an unresolved
					// promise: the later request can write input, but this invocation
					// is the one whose event loop lets the guest consume it.
					for (;;) await new Promise((resolve) => setTimeout(resolve, 10));
				})();
				ctx.waitUntil?.(pending);
				void pending.catch(() => {});
				// Finish the boot in the first request; waitUntil then only has to
				// keep the already-warm guest pumpable for the measured later command.
				await boot(vm);
				return Response.json({ ok: true, mode: "keepalive", tail: sharedOutput.text.slice(-200) });
			}
			if (path === "/probe") {
				return Response.json({ ok: true, mode: "probe", booted: sharedOutput.text.includes("boot-42"), stats: stats(vm), tail: sharedOutput.text.slice(-300) });
			}
			if (path === "/run") {
				const commandMs = await run(vm, Number(url.searchParams.get("timeout") ?? 10000));
				return Response.json({ ok: true, mode: "run", commandMs, stats: stats(vm), tail: sharedOutput.text.slice(-300) });
			}
			return Response.json({ ok: true, mode: "output", booted: sharedOutput.text.includes("boot-42"), tail: sharedOutput.text.slice(-1000) });
		} catch (e) {
			return Response.json({ ok: false, error: String(e), tail: sharedOutput.text.slice(-1000) }, { status: 500 });
		}
	},
};
