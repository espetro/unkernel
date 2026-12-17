// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-accelerated Node.js for programs in a 9p workspace. This is an
// explicit escape hatch, not guest Node.js: the process runs as the host
// user, on the host filesystem and network. Keep it to a workspace the
// caller already trusts.

import { spawn } from "node:child_process";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import type { HostCommand, HostCommandContext } from "../core/commands.ts";

export interface HostNodeCommandOptions {
	/** The guest path of the workspace this command may use. */
	guestRoot: string;
	/** The host directory mounted at guestRoot. Absolute paths are translated only inside it. */
	hostRoot: string;
	/** The host Node executable. Default process.execPath. */
	node?: string;
	/** Extra environment entries. These override the guest's. */
	env?: Readonly<Record<string, string>>;
	/** Also inherit this process's environment. Default false: host secrets do not leak into the command implicitly. */
	inheritEnv?: boolean;
}

function normalizeGuestRoot(root: string): string {
	if (!root.startsWith("/")) throw new Error("hostNodeCommand: guestRoot must be an absolute guest path");
	const out = path.posix.normalize(root);
	if (out === "/") throw new Error("hostNodeCommand: guestRoot must not be /");
	return out.endsWith("/") ? out.slice(0, -1) : out;
}

function mappedGuestPath(value: string, guestRoot: string, hostRoot: string): string | undefined {
	const normalized = path.posix.normalize(value);
	if (normalized === guestRoot) return hostRoot;
	const prefix = `${guestRoot}/`;
	if (!normalized.startsWith(prefix)) return undefined;
	const rest = normalized.slice(prefix.length).split("/");
	return path.join(hostRoot, ...rest);
}

function inheritedEnvironment(): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [key, value] of Object.entries(process.env)) if (typeof value === "string") out[key] = value;
	return out;
}

function mapEnvironment(env: Readonly<Record<string, string>>, guestRoot: string, hostRoot: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [key, value] of Object.entries(env)) {
		const one = mappedGuestPath(value, guestRoot, hostRoot);
		if (one !== undefined) {
			out[key] = one;
			continue;
		}
		if (/(^|_)PATH$/.test(key)) {
			out[key] = value.split(":").map((part) => mappedGuestPath(part, guestRoot, hostRoot) ?? part).join(":");
			continue;
		}
		out[key] = value;
	}
	return out;
}

function pipeGuestInput(ctx: HostCommandContext, input: Writable): () => Promise<void> {
	const reader = ctx.stdin.getReader();
	const done = (async () => {
		try {
			for (;;) {
				const r = await reader.read();
				if (r.done) break;
				await new Promise<void>((resolve, reject) => input.write(r.value, (error) => error ? reject(error) : resolve()));
			}
			input.end();
		} catch {
			input.destroy();
		} finally {
			reader.releaseLock();
		}
	})();
	return async () => {
		await reader.cancel().catch(() => {});
		await done.catch(() => {});
	};
}

async function pipeHostOutput(output: Readable, writable: WritableStream<Uint8Array | string>): Promise<void> {
	const writer = writable.getWriter();
	try {
		for await (const chunk of output) await writer.write(chunk as Uint8Array);
	} finally {
		try {
			await writer.close();
		} catch {
			// The guest process may already be gone; the caller sees that through the command's exit.
		}
		writer.releaseLock();
	}
}

/** A host command that runs host Node.js inside an explicitly shared workspace. */
export function hostNodeCommand(options: HostNodeCommandOptions): HostCommand {
	const guestRoot = normalizeGuestRoot(options.guestRoot);
	if (!path.isAbsolute(options.hostRoot)) throw new Error("hostNodeCommand: hostRoot must be an absolute host path");
	const hostRoot = path.resolve(options.hostRoot);
	const node = options.node ?? process.execPath;
	return async (ctx) => {
		const cwd = mappedGuestPath(ctx.cwd, guestRoot, hostRoot);
		if (cwd === undefined) throw new Error(`hostNodeCommand: run it under ${guestRoot}; cwd is ${ctx.cwd}`);
		const args = ctx.args.map((arg) => {
			const mapped = mappedGuestPath(arg, guestRoot, hostRoot);
			if (mapped !== undefined) return mapped;
			if (arg.startsWith("/")) throw new Error(`hostNodeCommand: ${JSON.stringify(arg)} is outside ${guestRoot}`);
			return arg;
		});
		const env: Record<string, string> = {
			...(options.inheritEnv ? inheritedEnvironment() : {}),
			...mapEnvironment(ctx.env, guestRoot, hostRoot),
			...(options.env ?? {}),
			PWD: cwd,
		};
		const detached = process.platform !== "win32";
		const child = spawn(node, args, { cwd, env, stdio: ["pipe", "pipe", "pipe"], detached });
		child.stdin.on("error", () => {}); // EPIPE is normal when the program does not read all of stdin.
		const cancelInput = pipeGuestInput(ctx, child.stdin);
		const exit = new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
			child.once("error", reject);
			child.once("exit", (code, signal) => resolve([code, signal]));
		});
		void exit.then(cancelInput, cancelInput);
		const output = Promise.all([
			pipeHostOutput(child.stdout, ctx.stdout),
			pipeHostOutput(child.stderr, ctx.stderr),
		]).catch(() => {
			child.kill("SIGTERM");
		});
		let killTimer: NodeJS.Timeout | undefined;
		const terminate = (signal: NodeJS.Signals) => {
			// POSIX: while the leader is known to be running, it is a
			// process-group leader so an abort can stop helper processes it
			// spawned as well. Do not signal the group after the leader exits:
			// its pid may already have been reused by an unrelated process.
			if (detached && child.exitCode === null && child.signalCode === null && child.pid !== undefined) {
				try {
					process.kill(-child.pid, signal);
					return;
				} catch { /* fall through to the direct child */ }
			}
			child.kill(signal);
		};
		const abort = () => {
			terminate("SIGTERM");
			killTimer = setTimeout(() => terminate("SIGKILL"), 2000);
			killTimer.unref();
		};
		ctx.signal.addEventListener("abort", abort, { once: true });
		try {
			const [code, signal] = await exit;
			await output;
			if (signal) return { signal };
			return code ?? 1;
		} finally {
			if (killTimer) clearTimeout(killTimer);
			ctx.signal.removeEventListener("abort", abort);
			if (child.exitCode === null && child.signalCode === null) terminate("SIGKILL");
		}
	};
}
