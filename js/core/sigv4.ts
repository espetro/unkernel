// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Dependency-free AWS Signature Version 4 request signing for the HTTP object
// chunk backend. The signer is intentionally small rather than a general AWS
// SDK: object operations use string URLs and bounded non-streaming bodies;
// unsignedPayload may pass streaming bodies through because it never reads them.

import type { HttpChunkStoreFetch } from "./chunk-store-http.ts";

const encoder = new TextEncoder();
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

function hex(data: ArrayBuffer | Uint8Array): string {
	const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
	let out = "";
	for (const byte of bytes) out += HEX[byte]!;
	return out;
}

async function sha256(data: Uint8Array): Promise<string> {
	return hex(await globalThis.crypto.subtle.digest("SHA-256", data as Uint8Array<ArrayBuffer>));
}

async function hmacKey(bytes: Uint8Array): Promise<CryptoKey> {
	return globalThis.crypto.subtle.importKey("raw", bytes as Uint8Array<ArrayBuffer>, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function hmac(key: CryptoKey, data: string): Promise<Uint8Array> {
	return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, encoder.encode(data) as Uint8Array<ArrayBuffer>));
}

function invalid(message: string): Error {
	return new TypeError(`invalid SigV4 signer ${message}`);
}

function encodeRfc3986(value: string): string {
	let out = "";
	for (const byte of encoder.encode(value)) {
		const c = String.fromCharCode(byte);
		out += /[A-Za-z0-9\-._~]/.test(c) ? c : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
	}
	return out;
}

function canonicalUri(path: string): string {
	let out = "";
	for (let i = 0; i < path.length; i++) {
		const triplet = path.slice(i, i + 3);
		if (path[i] === "%" && /^%[0-9A-Fa-f]{2}$/.test(triplet)) {
			out += triplet.toUpperCase();
			i += 2;
		} else if (path[i] === "/") {
			out += "/";
		} else {
			out += encodeRfc3986(path[i]!);
		}
	}
	return out;
}

function canonicalQuery(url: URL): string {
	const pairs: Array<[string, string]> = [];
	for (const [name, value] of url.searchParams) pairs.push([encodeRfc3986(name), encodeRfc3986(value)]);
	pairs.sort(([an, av], [bn, bv]) => {
		if (an !== bn) return an < bn ? -1 : 1;
		if (av === bv) return 0;
		return av < bv ? -1 : 1;
	});
	return pairs.map(([name, value]) => `${name}=${value}`).join("&");
}

function headerValue(value: string): string {
	return value.trim().replace(/\s+/g, " ");
}

function dates(at: Date): { short: string; long: string } {
	const iso = at.toISOString();
	return { short: iso.slice(0, 10).replaceAll("-", ""), long: `${iso.slice(0, 19).replaceAll("-", "").replaceAll(":", "")}Z` };
}

async function payloadBytes(body: BodyInit | null | undefined): Promise<Uint8Array> {
	if (body === undefined || body === null) return new Uint8Array(0);
	if (typeof body === "string") return encoder.encode(body);
	if (body instanceof ArrayBuffer) return new Uint8Array(body);
	if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
	throw invalid("body must be a string, ArrayBuffer or ArrayBuffer view");
}

export interface SigV4SignerOptions {
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken?: string;
	region: string;
	/** Signing service, default s3. */
	service?: string;
	/** Send/sign x-amz-content-sha256, default true for service s3 and false otherwise. */
	contentSha256Header?: boolean;
	/** Use UNSIGNED-PAYLOAD for HTTPS requests when the provider supports it. This avoids hashing large bodies during signing but removes payload bytes from the signature. */
	unsignedPayload?: boolean;
	/** Clock injection for deterministic tests; default the current time. */
	now?: () => Date;
}

/** AWS Signature Version 4 signer for small non-streaming HTTP object requests. */
export class SigV4RequestSigner {
	readonly region: string;
	readonly service: string;
	readonly contentSha256Header: boolean;
	readonly unsignedPayload: boolean;
	#accessKeyId: string;
	#secretAccessKey: string;
	#sessionToken?: string;
	#now: () => Date;
	#keys = new Map<string, Promise<CryptoKey>>();

	constructor(opts: SigV4SignerOptions) {
		if (!opts.accessKeyId || /[\r\n]/.test(opts.accessKeyId)) throw invalid("accessKeyId");
		if (!opts.secretAccessKey || /[\r\n]/.test(opts.secretAccessKey)) throw invalid("secretAccessKey");
		if (opts.sessionToken !== undefined && (!opts.sessionToken || /[\r\n]/.test(opts.sessionToken))) throw invalid("sessionToken");
		if (!opts.region || !/^[A-Za-z0-9-]+$/.test(opts.region)) throw invalid("region");
		if (opts.service !== undefined && !/^[A-Za-z0-9-]+$/.test(opts.service)) throw invalid("service");
		this.#accessKeyId = opts.accessKeyId;
		this.#secretAccessKey = opts.secretAccessKey;
		this.#sessionToken = opts.sessionToken;
		this.region = opts.region;
		this.service = opts.service ?? "s3";
		this.contentSha256Header = opts.contentSha256Header ?? this.service === "s3";
		this.unsignedPayload = opts.unsignedPayload ?? false;
		if (this.unsignedPayload && this.service !== "s3") throw invalid("unsignedPayload is only defined for service s3");
		this.#now = opts.now ?? (() => new Date());
	}

	async #hmacKeyBytes(key: Uint8Array, data: string): Promise<Uint8Array> {
		return hmac(await hmacKey(key), data);
	}

	#signingKey(shortDate: string): Promise<CryptoKey> {
		const existing = this.#keys.get(shortDate);
		if (existing) return existing;
		const promise = (async () => {
			const secret = encoder.encode(`AWS4${this.#secretAccessKey}`);
			const date = await this.#hmacKeyBytes(secret, shortDate);
			const region = await this.#hmacKeyBytes(date, this.region);
			const service = await this.#hmacKeyBytes(region, this.service);
			return hmacKey(await this.#hmacKeyBytes(service, "aws4_request"));
		})();
		this.#keys.set(shortDate, promise);
		return promise;
	}

	/** Return a copy of init with SigV4 headers for input, which must be a string URL. */
	async signRequest(input: string, init: RequestInit = {}): Promise<RequestInit> {
		if (typeof input !== "string") throw invalid("input must be a string URL");
		let url: URL;
		try {
			url = new URL(input);
		} catch {
			throw invalid("input must be an absolute URL");
		}
		if (url.protocol !== "http:" && url.protocol !== "https:") throw invalid("input must be an http(s) URL");
		const method = (init.method ?? "GET").toUpperCase();
		if (this.unsignedPayload && url.protocol !== "https:") throw invalid("unsignedPayload needs an https URL");
		const payloadHash = this.unsignedPayload ? "UNSIGNED-PAYLOAD" : await sha256(await payloadBytes(init.body));
		const stamp = dates(this.#now());
		const headers = new Headers(init.headers);
		if (this.contentSha256Header) headers.set("x-amz-content-sha256", payloadHash);
		headers.set("x-amz-date", stamp.long);
		if (this.#sessionToken) headers.set("x-amz-security-token", this.#sessionToken);

		const signed = new Map<string, string>();
		signed.set("host", url.host);
		if (this.contentSha256Header) signed.set("x-amz-content-sha256", payloadHash);
		signed.set("x-amz-date", stamp.long);
		if (this.#sessionToken) signed.set("x-amz-security-token", this.#sessionToken);
		for (const [name, value] of headers) {
			if (name !== "authorization" && name !== "host") signed.set(name, headerValue(value));
		}
		const names = [...signed.keys()].sort();
		const canonicalHeaders = names.map((name) => `${name}:${signed.get(name)!}\n`).join("");
		const signedNames = names.join(";");
		const canonical = [
			method,
			canonicalUri(url.pathname || "/"),
			canonicalQuery(url),
			canonicalHeaders,
			signedNames,
			payloadHash,
		].join("\n");
		const scope = `${stamp.short}/${this.region}/${this.service}/aws4_request`;
		const stringToSign = `AWS4-HMAC-SHA256\n${stamp.long}\n${scope}\n${await sha256(encoder.encode(canonical))}`;
		const signature = hex(await hmac(await this.#signingKey(stamp.short), stringToSign));
		headers.set("authorization", `AWS4-HMAC-SHA256 Credential=${this.#accessKeyId}/${scope}, SignedHeaders=${signedNames}, Signature=${signature}`);
		return { ...init, method, headers };
	}
}

/** Fetch wrapper which signs each small object request. */
export function sigV4Fetch(opts: SigV4SignerOptions, fetchFn: HttpChunkStoreFetch = globalThis.fetch.bind(globalThis)): HttpChunkStoreFetch {
	const signer = new SigV4RequestSigner(opts);
	return async (input, init) => fetchFn(input, await signer.signRequest(input, init));
}
