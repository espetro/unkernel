// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-accelerated HTTP(S) GET as a host command. This is an explicit
// escape hatch: the request runs as the host, with the host's resolver,
// network, TLS implementation and reachability, not through the guest's
// emulated networking or TLS stack.

import type { HostCommand, HostCommandContext } from "./commands.ts";

/** Which URLs a hostFetchCommand may request: true for any http(s) URL, exact host names or "*.suffix" patterns, or a callback. */
export type HostFetchAllow = true | string | readonly string[] | ((url: URL, ctx: HostCommandContext) => boolean | Promise<boolean>);

export interface HostFetchCommandOptions {
	/** Required so broad host-network access is an explicit choice. Use true for every http(s) URL, or constrain hosts before exposing the command to less-trusted guests. */
	allow: HostFetchAllow;
	/** Fetch implementation. Default globalThis.fetch. */
	fetch?: typeof fetch;
	/** Optional total request timeout in milliseconds. Default no timeout. */
	timeoutMs?: number;
	/** Optional response body byte cap. Default no cap. When decompress is set, this caps decoded output bytes. */
	maxBodyBytes?: number;
	/** Decode an artifact-compressed response payload before stdout. Currently "gzip", for .tar.gz/.tgz-style payloads; HTTP Content-Encoding is already handled by fetch. Default no artifact decoding. */
	decompress?: "gzip";
	/** Redirects followed. Default 10. */
	maxRedirects?: number;
}

const writeStderr = async (ctx: HostCommandContext, text: string): Promise<void> => {
	const writer = ctx.stderr.getWriter();
	try {
		await writer.write(text);
	} finally {
		writer.releaseLock();
	}
};

const hostMatches = (host: string, pattern: string): boolean => {
	pattern = pattern.trim().toLowerCase();
	if (!pattern) return false;
	if (pattern === "*") return true;
	if (pattern.startsWith("*.")) {
		const suffix = pattern.slice(2);
		return suffix.length > 0 && host.endsWith(`.${suffix}`);
	}
	return host === pattern;
};

const allowed = async (allow: HostFetchAllow, url: URL, ctx: HostCommandContext): Promise<boolean> => {
	if (allow === true) return true;
	if (typeof allow === "string") return hostMatches(url.hostname, allow);
	if (typeof allow === "function") return await allow(url, ctx);
	return allow.some((pattern) => hostMatches(url.hostname, pattern));
};

const parseUrl = (value: string): URL => {
	const url = new URL(value);
	if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error(`unsupported URL protocol ${JSON.stringify(url.protocol)}`);
	if (url.username || url.password) throw new Error("credentials in URLs are not supported");
	return url;
};

const pipeBody = async (response: Response, ctx: HostCommandContext, maxBodyBytes: number | undefined, decompress: "gzip" | undefined): Promise<void> => {
	const writer = ctx.stdout.getWriter();
	let total = 0;
	const write = async (chunk: Uint8Array): Promise<void> => {
		total += chunk.byteLength;
		if (maxBodyBytes !== undefined && total > maxBodyBytes) throw new Error(`response body exceeds ${maxBodyBytes} bytes`);
		await writer.write(chunk);
	};
	try {
		let body = response.body;
		if (!body) {
			const bytes = new Uint8Array(await response.arrayBuffer());
			body = new Response(bytes).body;
			if (!body) {
				await write(bytes);
				return;
			}
		}
		if (decompress === "gzip") {
			if (typeof DecompressionStream === "undefined") throw new Error("gzip decompression is not available in this host");
			body = body.pipeThrough(new DecompressionStream("gzip"));
		}
		const reader = body.getReader();
		try {
			for (;;) {
				const next = await reader.read();
				if (next.done) break;
				await write(next.value);
			}
		} catch (e) {
			await reader.cancel().catch(() => {});
			throw e;
		} finally {
			reader.releaseLock();
		}
	} finally {
		writer.releaseLock();
	}
};

/**
 * A host command that streams an HTTP(S) GET response body to stdout.
 *
 * Guest usage is intentionally small rather than curl-compatible:
 *
 *   kwfetch https://example.com/file > /tmp/file
 *
 * The command follows redirects when the host exposes them for inspection
 * (checking each target against `allow`; opaque browser redirects fail),
 * requires a 2xx final response, exits 2 for usage errors and
 * exits 1 for network/HTTP failures. It does not accept a request body,
 * credentials, methods, or arbitrary curl options.
 */
export function hostFetchCommand(options: HostFetchCommandOptions): HostCommand {
	if (!options || options.allow === undefined) throw new Error("hostFetchCommand: options.allow is required (true, host patterns, or a callback)");
	if (options.timeoutMs !== undefined && (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) throw new Error("hostFetchCommand: timeoutMs must be positive");
	if (options.maxBodyBytes !== undefined && (!Number.isSafeInteger(options.maxBodyBytes) || options.maxBodyBytes < 0)) throw new Error("hostFetchCommand: maxBodyBytes must be a non-negative integer");
	if (options.maxRedirects !== undefined && (!Number.isSafeInteger(options.maxRedirects) || options.maxRedirects < 0)) throw new Error("hostFetchCommand: maxRedirects must be a non-negative integer");
	if (options.decompress !== undefined && options.decompress !== "gzip") throw new Error("hostFetchCommand: decompress must be \"gzip\"");
	const fetchImpl = options.fetch ?? globalThis.fetch?.bind(globalThis);
	if (!fetchImpl) throw new Error("hostFetchCommand: this host has no fetch implementation");
	const maxRedirects = options.maxRedirects ?? 10;

	return async (ctx) => {
		if (ctx.args.length !== 1 || ctx.args[0]!.startsWith("-")) {
			await writeStderr(ctx, `usage: ${ctx.name} URL\n`);
			return 2;
		}

		const ac = new AbortController();
		const abortFromGuest = () => ac.abort(ctx.signal.reason ?? new Error(`${ctx.name}: the guest process is gone`));
		ctx.signal.addEventListener("abort", abortFromGuest, { once: true });
		let timer: ReturnType<typeof setTimeout> | undefined;
		if (options.timeoutMs !== undefined) {
			timer = setTimeout(() => ac.abort(new Error(`timed out after ${options.timeoutMs} ms`)), options.timeoutMs);
			if (typeof timer === "object" && timer && "unref" in timer && typeof timer.unref === "function") timer.unref();
		}

		try {
			let url = parseUrl(ctx.args[0]!);
			for (let redirects = 0; ; redirects++) {
				if (!(url.protocol === "https:" || url.protocol === "http:")) throw new Error(`unsupported URL protocol ${JSON.stringify(url.protocol)}`);
				if (!await allowed(options.allow, url, ctx)) throw new Error(`host ${url.hostname} is not allowed`);
				const response = await fetchImpl(url, { method: "GET", redirect: "manual", signal: ac.signal });
				if (response.type === "opaqueredirect") {
					throw new Error("the host makes redirect responses opaque, so this redirect cannot be checked against the allow rule; use a direct URL");
				}
				const location = response.headers.get("location");
				if (response.status >= 300 && response.status < 400 && location) {
					if (redirects >= maxRedirects) {
						await response.body?.cancel().catch(() => {});
						throw new Error(`too many redirects (more than ${maxRedirects})`);
					}
					const next = parseUrl(new URL(location, url).toString());
					await response.body?.cancel().catch(() => {});
					url = next;
					continue;
				}
				if (!response.ok) {
					await response.body?.cancel().catch(() => {});
					throw new Error(`${url}: HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ""}`);
				}
				await pipeBody(response, ctx, options.maxBodyBytes, options.decompress);
				return 0;
			}
		} catch (e) {
			if (ctx.signal.aborted) return { signal: "SIGTERM" };
			if (ac.signal.aborted && options.timeoutMs !== undefined && /timed out/.test(String((ac.signal as AbortSignal).reason ?? ""))) throw new Error(`timed out after ${options.timeoutMs} ms`);
			throw e;
		} finally {
			if (timer) clearTimeout(timer);
			ctx.signal.removeEventListener("abort", abortFromGuest);
		}
	};
}
