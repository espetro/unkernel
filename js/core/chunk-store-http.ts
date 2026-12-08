// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// HTTP object-store ChunkStoreBackend. The wire shape is deliberately the
// small object-store subset common to S3/R2-style endpoints and presigned or
// application-proxied object URLs: HEAD/GET/PUT/DELETE one object by key.
// Authentication, signing, CORS and endpoint policy belong to the caller or
// its proxy; this adapter never puts endpoint URLs or response bodies into
// errors.

import { assertChunkKey, type ChunkStoreBackend, type ChunkStoreEntry } from "./chunk-store.ts";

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
	/** Enable object enumeration through the S3 ListObjectsV2 XML API at baseUrl. Enable only for an endpoint that implements that API; the portable object subset itself has no listing operation. */
	listObjects?: boolean;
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

function decodeXml(text: string): string {
	return text.replace(/&(amp|lt|gt|quot|apos|#[0-9]+|#x[0-9A-Fa-f]+);/g, (entity, body: string) => {
		if (body === "amp") return "&";
		if (body === "lt") return "<";
		if (body === "gt") return ">";
		if (body === "quot") return '"';
		if (body === "apos") return "'";
		const code = body.startsWith("#x") ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
		return Number.isSafeInteger(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
	});
}

function xmlTag(block: string, name: string): string | undefined {
	const match = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`).exec(block);
	return match ? decodeXml(match[1]!) : undefined;
}

function parseListObjectsV2(xml: string, prefix: string): { entries: ChunkStoreEntry[]; truncated: boolean; nextContinuation?: string } {
	if (!/<ListBucketResult(?:\s[^>]*)?>/.test(xml)) throw new Error("chunk object list did not return a ListBucketResult document");
	const entries: ChunkStoreEntry[] = [];
	const seen = new Set<string>();
	for (const match of xml.matchAll(/<Contents(?:\s[^>]*)?>([\s\S]*?)<\/Contents>/g)) {
		const block = match[1]!;
		const objectKey = xmlTag(block, "Key");
		const sizeText = xmlTag(block, "Size");
		if (objectKey === undefined || sizeText === undefined) throw new Error("chunk object list returned an incomplete Contents entry");
		if (!objectKey.startsWith(prefix)) throw new Error("chunk object list returned an object outside its requested prefix");
		const rest = objectKey.slice(prefix.length);
		const parts = rest.split("/");
		if (parts.length !== 2 || !/^[0-9a-f]{2}$/.test(parts[0]!) || !/^[0-9a-f]{64}$/.test(parts[1]!) || parts[0] !== parts[1]!.slice(0, 2)) throw new Error("chunk object list returned an object outside the chunk key layout");
		const bytes = Number(sizeText);
		if (!Number.isSafeInteger(bytes) || bytes < 0 || String(bytes) !== sizeText) throw new Error("chunk object list returned an invalid object size");
		const key = `sha256:${parts[1]}`;
		if (seen.has(key)) throw new Error("chunk object list returned a duplicate object");
		seen.add(key);
		entries.push({ key, bytes });
	}
	const truncatedText = xmlTag(xml, "IsTruncated");
	if (truncatedText !== "true" && truncatedText !== "false") throw new Error("chunk object list returned invalid truncation state");
	const truncated = truncatedText === "true";
	const nextContinuation = xmlTag(xml, "NextContinuationToken");
	return { entries, truncated, ...(nextContinuation === undefined ? {} : { nextContinuation }) };
}

/** Content-addressed chunks over the portable HTTP object subset. */
export class HttpChunkStoreBackend implements ChunkStoreBackend {
	readonly name: string;
	readonly baseUrl: string;
	readonly prefix: string;
	#headers: HttpChunkStoreBackendOptions["headers"];
	#retryUnauthorized: boolean;
	#fetch: HttpChunkStoreFetch;
	#listObjects: boolean;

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
		this.#listObjects = opts.listObjects ?? false;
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

	async #send(operation: string, url: string, init: RequestInit, refresh = false): Promise<Response> {
		const headers = typeof this.#headers === "function" ? await this.#headers(refresh) : this.#headers;
		try {
			return await this.#fetch(url, { ...init, ...(headers ? { headers } : {}) });
		} catch {
			throw new HttpChunkStoreError(operation, 0);
		}
	}

	async #request(operation: string, url: string, init: RequestInit, { missingOk = false }: { missingOk?: boolean } = {}): Promise<Response> {
		let response = await this.#send(operation, url, init);
		if (this.#retryUnauthorized && typeof this.#headers === "function" && (response.status === 401 || response.status === 403)) {
			await response.body?.cancel().catch(() => {});
			response = await this.#send(operation, url, init, true);
		}
		if (response.status === 404 && missingOk) return response;
		if (response.status < 200 || response.status >= 300) {
			await response.body?.cancel().catch(() => {});
			throw new HttpChunkStoreError(operation, response.status);
		}
		return response;
	}

	async has(key: string): Promise<boolean> {
		const response = await this.#request("check", this.#url(key), { method: "HEAD" }, { missingOk: true });
		return response.status !== 404;
	}

	async get(key: string): Promise<Uint8Array | undefined> {
		const response = await this.#request("read", this.#url(key), { method: "GET" }, { missingOk: true });
		if (response.status === 404) {
			await response.body?.cancel().catch(() => {});
			return undefined;
		}
		return new Uint8Array(await response.arrayBuffer());
	}

	async put(key: string, data: Uint8Array): Promise<void> {
		const response = await this.#request("write", this.#url(key), { method: "PUT", body: data.slice() }, { missingOk: true });
		if (response.status === 404) {
			await response.body?.cancel().catch(() => {});
			throw new HttpChunkStoreError("write", 404);
		}
	}

	async delete(key: string): Promise<void> {
		const response = await this.#request("delete", this.#url(key), { method: "DELETE" }, { missingOk: true });
		if (response.status === 404) await response.body?.cancel().catch(() => {});
	}

	#listUrl(continuation?: string): string {
		const url = new URL(this.baseUrl);
		// S3 bucket operations use the bucket resource itself (/bucket, or /
		// for virtual-hosted buckets), not an object key with an empty name.
		if (url.pathname.length > 1 && url.pathname.endsWith("/")) url.pathname = url.pathname.slice(0, -1);
		url.search = "";
		url.searchParams.set("list-type", "2");
		url.searchParams.set("prefix", this.prefix);
		url.searchParams.set("max-keys", "1000");
		if (continuation !== undefined) url.searchParams.set("continuation-token", continuation);
		return url.toString();
	}

	/** List objects through the opt-in S3 ListObjectsV2 API. */
	async *list(): AsyncGenerator<ChunkStoreEntry> {
		if (!this.#listObjects) throw new Error("HTTP object chunk-store listing is disabled; pass listObjects: true only for an S3 ListObjectsV2-compatible endpoint");
		let continuation: string | undefined;
		do {
			const response = await this.#request("list", this.#listUrl(continuation), { method: "GET" });
			const page = parseListObjectsV2(await response.text(), this.prefix);
			for (const entry of page.entries) yield entry;
			continuation = page.truncated ? page.nextContinuation : undefined;
			if (page.truncated && !continuation) throw new Error("chunk object list returned truncation without a continuation token");
		} while (continuation !== undefined);
	}
}
