// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// HTTP object-store ChunkStoreBackend. The wire shape is deliberately the
// small object-store subset common to S3/R2-style endpoints and presigned or
// application-proxied object URLs: HEAD/GET/PUT/DELETE one object by key.
// Authentication, signing, CORS and endpoint policy belong to the caller or
// its proxy; this adapter never puts endpoint URLs or response bodies into
// errors.

import { assertChunkKey, type ChunkStoreBackend } from "./chunk-store.ts";

export type HttpChunkStoreFetch = (input: string, init?: RequestInit) => Promise<Response>;
export type HttpChunkStoreHeaders = (refresh?: boolean) => HeadersInit | Promise<HeadersInit>;

export interface HttpChunkStoreBackendOptions {
	/** Endpoint prefix under which chunk objects live, for example https://host.example/bucket/. Query and fragment are ignored; per-object signing belongs in fetchFn or a proxy. */
	baseUrl: string;
	/** Object key prefix inside the endpoint, default "unkernel/chunks". */
	prefix?: string;
	/** Static or caller-refreshed authentication/proxy headers. A function receives refresh=true when retrying after HTTP 401/403. */
	headers?: HeadersInit | HttpChunkStoreHeaders;
	/** Retry an object operation once after HTTP 401/403 when caller-supplied headers can reflect rotated credentials. */
	retryUnauthorized?: boolean;
	/** Fetch implementation, default globalThis.fetch. */
	fetchFn?: HttpChunkStoreFetch;
	name?: string;
}

export class HttpChunkStoreError extends Error {
	readonly code = "CHUNK_STORE_HTTP";
	readonly operation: string;
	readonly status: number;
	constructor(operation: string, status: number) {
		super(status ? `chunk object ${operation} failed with HTTP status ${status}` : `chunk object ${operation} failed before an HTTP response`);
		this.name = "HttpChunkStoreError";
		this.operation = operation;
		this.status = status;
	}
}

function invalid(message: string): Error {
	return new TypeError(`invalid HTTP chunk store ${message}`);
}

function validSegment(segment: string): boolean {
	// Segments are percent-encoded before URL resolution. The only unsafe
	// non-empty values are the dot segments URL resolution would normalize away.
	return segment.length > 0 && segment !== "." && segment !== "..";
}

function cleanPrefix(prefix: string): string {
	if (!prefix) return "";
	const segments = prefix.split("/");
	if (segments.some((segment) => !validSegment(segment))) throw invalid(`prefix ${JSON.stringify(prefix)}`);
	return `${segments.join("/")}/`;
}

function encodePath(path: string): string {
	return path.split("/").map((segment) => encodeURIComponent(segment)).join("/");
}

/** Content-addressed chunks over the portable HTTP object subset. */
export class HttpChunkStoreBackend implements ChunkStoreBackend {
	readonly name: string;
	readonly baseUrl: string;
	readonly prefix: string;
	#headers: HttpChunkStoreBackendOptions["headers"];
	#retryUnauthorized: boolean;
	#fetch: HttpChunkStoreFetch;

	constructor(opts: HttpChunkStoreBackendOptions) {
		let base;
		try {
			base = new URL(opts.baseUrl);
		} catch {
			throw invalid(`baseUrl ${JSON.stringify(opts.baseUrl)}`);
		}
		if (base.protocol !== "https:" && base.protocol !== "http:") throw invalid(`baseUrl protocol ${base.protocol}`);
		if (!base.pathname.endsWith("/")) base.pathname += "/";
		base.search = "";
		base.hash = "";
		this.baseUrl = base.toString();
		this.prefix = cleanPrefix(opts.prefix ?? "unkernel/chunks");
		this.#headers = opts.headers;
		this.#retryUnauthorized = opts.retryUnauthorized ?? false;
		this.#fetch = opts.fetchFn ?? globalThis.fetch.bind(globalThis);
		this.name = opts.name ?? "http-object-chunks";
	}

	#objectPath(key: string): string {
		assertChunkKey(key);
		const hex = key.slice("sha256:".length);
		return `${this.prefix}${hex.slice(0, 2)}/${hex}`;
	}

	#url(key: string): string {
		return new URL(encodePath(this.#objectPath(key)), this.baseUrl).toString();
	}

	async #send(operation: string, key: string, init: RequestInit, refresh = false): Promise<Response> {
		const headers = typeof this.#headers === "function" ? await this.#headers(refresh) : this.#headers;
		try {
			return await this.#fetch(this.#url(key), { ...init, ...(headers ? { headers } : {}) });
		} catch {
			throw new HttpChunkStoreError(operation, 0);
		}
	}

	async #request(operation: string, key: string, init: RequestInit): Promise<Response> {
		let response = await this.#send(operation, key, init);
		if (this.#retryUnauthorized && typeof this.#headers === "function" && (response.status === 401 || response.status === 403)) {
			await response.body?.cancel().catch(() => {});
			response = await this.#send(operation, key, init, true);
		}
		if (response.status === 404) return response;
		if (response.status < 200 || response.status >= 300) {
			await response.body?.cancel().catch(() => {});
			throw new HttpChunkStoreError(operation, response.status);
		}
		return response;
	}

	async has(key: string): Promise<boolean> {
		const response = await this.#request("check", key, { method: "HEAD" });
		return response.status !== 404;
	}

	async get(key: string): Promise<Uint8Array | undefined> {
		const response = await this.#request("read", key, { method: "GET" });
		if (response.status === 404) {
			await response.body?.cancel().catch(() => {});
			return undefined;
		}
		return new Uint8Array(await response.arrayBuffer());
	}

	async put(key: string, data: Uint8Array): Promise<void> {
		const response = await this.#request("write", key, { method: "PUT", body: data.slice() });
		if (response.status === 404) {
			await response.body?.cancel().catch(() => {});
			throw new HttpChunkStoreError("write", 404);
		}
	}

	async delete(key: string): Promise<void> {
		const response = await this.#request("delete", key, { method: "DELETE" });
		if (response.status === 404) await response.body?.cancel().catch(() => {});
	}
}
