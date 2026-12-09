// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Separately driven host jobs for host commands. A serverless or client-side
// shell often cannot start host I/O on the kernel's vsock path; it needs a
// live request or UI turn to own that work. HostJobPump is the small shared
// piece: the command invocation registers a tokenized job, a live caller
// waits with needed() and starts queued work with pump(), and an embedding
// invocation can execute one token later with run(token).
//
// In an ordinary host the default pump executes jobs itself. In a serverless
// object, startJob can instead self-RPC or schedule a live invocation which
// calls run(token); the closure stays in this isolate's registry and is never
// serialized.

import { CommandError, type CommandsOption, type HostCommand, type HostCommandContext } from "./commands.ts";

/** The invocation passed to one host job. */
export interface HostJobInvocation {
	/** The opaque token an embedding invocation passes back to run(). */
	readonly token: string;
	/** Aborts when the caller that submitted the job is cancelled while it runs. */
	readonly signal: AbortSignal;
}

/** One unit of host work. */
export type HostJobBody<T> = (job: HostJobInvocation) => T | Promise<T>;

/** Starts one queued job, or arranges for a live invocation to call run(token). */
export type HostJobLauncher = (token: string) => void | Promise<void>;

export interface HostJobPumpOptions {
	/** Custom job starter. Default: pump() executes the job in the current host. */
	startJob?: HostJobLauncher;
	/** Token source, for deterministic tests. Default globalThis.crypto.randomUUID(). */
	randomToken?: () => string;
}

export interface HostJobPumpStats {
	submitted: number;
	completed: number;
	failed: number;
	cancelled: number;
	launchFailed: number;
	queued: number;
	starting: number;
	running: number;
}

type JobState = "queued" | "starting" | "running";

interface Job<T> {
	token: string;
	run: HostJobBody<T>;
	controller: AbortController;
	resolve: (value: T | PromiseLike<T>) => void;
	reject: (reason?: unknown) => void;
	state: JobState;
	cleanup: () => void;
}

function cancelReason(reason: unknown): unknown {
	return reason instanceof Error ? reason : new Error("host job cancelled");
}

function defaultToken(): string {
	const randomUUID = globalThis.crypto?.randomUUID;
	if (typeof randomUUID !== "function") throw new Error("host job pump needs globalThis.crypto.randomUUID or a randomToken option");
	return randomUUID.call(globalThis.crypto);
}

/** Tokenized host-job registry and pump for asynchronous host commands. */
export class HostJobPump {
	#jobs = new Map<string, Job<unknown>>();
	#queue: string[] = [];
	#need?: { promise: Promise<void>; resolve: () => void };
	#startJob: HostJobLauncher | undefined;
	#randomToken: () => string;
	#submitted = 0;
	#completed = 0;
	#failed = 0;
	#cancelled = 0;
	#launchFailed = 0;

	constructor(opts: HostJobPumpOptions = {}) {
		if (opts.startJob !== undefined && typeof opts.startJob !== "function") throw new TypeError("host job startJob must be a function");
		if (opts.randomToken !== undefined && typeof opts.randomToken !== "function") throw new TypeError("host job randomToken must be a function");
		this.#startJob = opts.startJob;
		this.#randomToken = opts.randomToken ?? defaultToken;
	}

	get stats(): HostJobPumpStats {
		let queued = 0, starting = 0, running = 0;
		for (const job of this.#jobs.values()) {
			if (job.state === "queued") queued++;
			else if (job.state === "starting") starting++;
			else running++;
		}
		return { submitted: this.#submitted, completed: this.#completed, failed: this.#failed, cancelled: this.#cancelled, launchFailed: this.#launchFailed, queued, starting, running };
	}

	/** Register work and wait for its result. Work starts only after a live caller pumps it. */
	submit<T>(run: HostJobBody<T>, opts: { signal?: AbortSignal } = {}): Promise<T> {
		if (typeof run !== "function") throw new TypeError("host job must be a function");
		if (opts.signal?.aborted) return Promise.reject(cancelReason(opts.signal.reason));
		let token = "";
		for (let attempt = 0; attempt < 100; attempt++) {
			token = this.#randomToken();
			if (typeof token !== "string" || !token) throw new TypeError("host job token must be a non-empty string");
			if (!this.#jobs.has(token)) break;
			if (attempt === 99) throw new Error("host job token source keeps producing collisions");
		}
		this.#submitted++;
		return new Promise<T>((resolve, reject) => {
			const controller = new AbortController();
			const job: Job<T> = {
				token,
				run,
				controller,
				resolve,
				reject,
				state: "queued",
				cleanup: () => {},
			};
			const onAbort = () => {
				const reason = cancelReason(opts.signal?.reason);
				if (job.state === "queued" || job.state === "starting") {
					const at = this.#queue.indexOf(token);
					if (at >= 0) this.#queue.splice(at, 1);
					this.#jobs.delete(token);
					job.cleanup();
					this.#cancelled++;
					reject(reason);
				} else if (job.state === "running") {
					controller.abort(reason);
				}
			};
			job.cleanup = () => opts.signal?.removeEventListener("abort", onAbort);
			opts.signal?.addEventListener("abort", onAbort, { once: true });
			this.#jobs.set(token, job as Job<unknown>);
			this.#queue.push(token);
			this.#need?.resolve();
			this.#need = undefined;
		});
	}

	/** Resolves once at least one job is queued. Callers normally race this with guest output/input and then call pump(). */
	needed(): Promise<void> {
		if (this.#queue.length) return Promise.resolve();
		if (!this.#need) {
			let resolve!: () => void;
			const promise = new Promise<void>((r) => { resolve = r; });
			this.#need = { promise, resolve };
		}
		return this.#need.promise;
	}

	/**
	 * Start every queued job and return once their starters have been invoked,
	 * not when the jobs finish. With no custom starter each job executes as an
	 * independent asynchronous task here; long-running work must not occupy the
	 * caller that is pumping guest I/O.
	 */
	async pump(): Promise<void> {
		const tokens = this.#queue.splice(0);
		for (const token of tokens) {
			const job = this.#jobs.get(token);
			if (!job || job.state !== "queued") continue;
			job.state = "starting";
			const failed = (error: unknown) => {
				if (this.#jobs.get(token) === job && job.state === "starting") {
					this.#jobs.delete(token);
					job.cleanup();
					this.#launchFailed++;
					job.reject(error);
				}
			};
			try {
				const started = this.#startJob ? this.#startJob(token) : this.run(token);
				void Promise.resolve(started).catch(failed);
			} catch (error) {
				failed(error);
			}
		}
	}

	/**
	 * Execute one token in this invocation. The job's submit() promise receives
	 * its result or error; run() itself resolves either way, so an RPC or shell
	 * request failure is not confused with the command's own failure.
	 */
	async run(token: string): Promise<void> {
		const job = this.#jobs.get(token);
		if (!job) throw new Error(`host job ${JSON.stringify(token)} is unknown or already settled`);
		if (job.state === "running") throw new Error(`host job ${JSON.stringify(token)} is already running`);
		const at = this.#queue.indexOf(token);
		if (at >= 0) this.#queue.splice(at, 1);
		job.state = "running";
		try {
			const value = await job.run({ token, signal: job.controller.signal });
			this.#completed++;
			job.resolve(value);
		} catch (error) {
			this.#failed++;
			job.reject(error);
		} finally {
			this.#jobs.delete(token);
			job.cleanup();
		}
	}

	/** Wrap one host command so the handler runs as a host job. Its context signal is the job's cooperative cancellation signal. */
	wrapCommand(handler: HostCommand): HostCommand {
		if (typeof handler !== "function") throw new CommandError("EINVAL", "host job command handler is not a function");
		return (ctx: HostCommandContext) => this.submit((job) => handler({ ...ctx, signal: job.signal }), { signal: ctx.signal });
	}

	/** Wrap a createKernel({ commands }) table. */
	wrapCommands(commands: CommandsOption): CommandsOption {
		const out: CommandsOption = {};
		for (const [name, handler] of Object.entries(commands)) out[name] = this.wrapCommand(handler);
		return out;
	}
}
