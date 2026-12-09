// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The Node device kinds (core/devices.ts): "file" disks and "direct"
// networking over host sockets. Used by the Node platform on the caller's
// thread and by the kernel worker (worker-entry.ts).

import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { coreDevices, extendDevices, type DeviceContext, type DeviceRegistry, type FileDiskSpec, type FileGenerationChunkStoreSpec, type FileGenerationDiskSpec } from "../core/devices.ts";
import { CowDisk } from "../core/block.ts";
import { HttpChunkStoreBackend, type HttpChunkStoreFetch } from "../core/chunk-store-http.ts";
import { SigV4RequestSigner, sigV4Fetch, type SigV4SignerOptions } from "../core/sigv4.ts";
import { FileBase, FileDisk } from "./disk.ts";
import { openFileGenerationDataDisk } from "./generation-disk.ts";
import { bundledBoot } from "../core/kernel.ts";
import { directBackend } from "./net.ts";

function invalidChunkStore(message: string): Error {
	return new Error(`file-generations chunkStore: ${message}`);
}

function headerRecord(input: Record<string, string> | undefined, what: string): Record<string, string> {
	const out: Record<string, string> = {};
	if (input === undefined) return out;
	if (typeof input !== "object" || input === null || Array.isArray(input)) throw invalidChunkStore(`${what} must be a plain header record`);
	const seen = new Set<string>();
	for (const [name, value] of Object.entries(input)) {
		if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) throw invalidChunkStore(`${what} has an invalid header name`);
		if (typeof value !== "string" || /[\r\n]/.test(value)) throw invalidChunkStore(`${what} has an invalid value for ${name}`);
		const lower = name.toLowerCase();
		if (seen.has(lower)) throw invalidChunkStore(`${what} has duplicate header ${name}`);
		seen.add(lower);
		out[name] = value;
	}
	return out;
}

function mergeHeaders(headers: Record<string, string>, additions: Record<string, string>): void {
	for (const [name, value] of Object.entries(additions)) {
		if (Object.keys(headers).some((existing) => existing.toLowerCase() === name.toLowerCase())) throw invalidChunkStore(`header ${name} is configured twice`);
		headers[name] = value;
	}
}

function parseHeadersFile(text: string): Record<string, string> {
	let input: unknown;
	try {
		input = JSON.parse(text);
	} catch {
		throw invalidChunkStore("headersFile must contain JSON");
	}
	if (typeof input !== "object" || input === null || Array.isArray(input)) throw invalidChunkStore("headersFile must contain an object");
	const file = input as Record<string, unknown>;
	for (const key of Object.keys(file)) if (!["schemaVersion", "headers"].includes(key)) throw invalidChunkStore(`headersFile has unknown field ${key}`);
	if (file.schemaVersion !== 1) throw invalidChunkStore("headersFile schemaVersion must be 1");
	return headerRecord(file.headers as Record<string, string> | undefined, "headersFile headers");
}

async function readHeadersFile(path: string): Promise<Record<string, string>> {
	let text: string;
	try {
		text = await readFile(path, "utf8");
	} catch {
		throw invalidChunkStore("headersFile cannot be read");
	}
	return parseHeadersFile(text);
}

function readHeadersFileSync(path: string): Record<string, string> {
	let text: string;
	try {
		text = readFileSync(path, "utf8");
	} catch {
		throw invalidChunkStore("headersFile cannot be read");
	}
	return parseHeadersFile(text);
}

function requiredEnv(envName: string, what: string): string {
	if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envName)) throw invalidChunkStore(`${what} has an invalid environment variable name`);
	const value = process.env[envName];
	if (value === undefined) throw invalidChunkStore(`${what} needs environment variable ${envName}`);
	if (/[\r\n]/.test(value)) throw invalidChunkStore(`${what} has an invalid value`);
	return value;
}

function hasAuthorization(headers: Record<string, string>): boolean {
	return Object.keys(headers).some((name) => name.toLowerCase() === "authorization");
}

function credentialValue(input: unknown, what: string): string {
	if (typeof input !== "string" || !input || /[\r\n]/.test(input)) throw invalidChunkStore(`signing credentialsFile has an invalid ${what}`);
	return input;
}

function parseSigV4CredentialsFile(text: string): Pick<SigV4SignerOptions, "accessKeyId" | "secretAccessKey" | "sessionToken"> {
	let input: unknown;
	try {
		input = JSON.parse(text);
	} catch {
		throw invalidChunkStore("signing credentialsFile must contain JSON");
	}
	if (typeof input !== "object" || input === null || Array.isArray(input)) throw invalidChunkStore("signing credentialsFile must contain an object");
	const file = input as Record<string, unknown>;
	for (const key of Object.keys(file)) if (!["schemaVersion", "accessKeyId", "secretAccessKey", "sessionToken"].includes(key)) throw invalidChunkStore(`signing credentialsFile has unknown field ${JSON.stringify(key)}`);
	if (file.schemaVersion !== 1) throw invalidChunkStore("signing credentialsFile schemaVersion must be 1");
	const out: Pick<SigV4SignerOptions, "accessKeyId" | "secretAccessKey" | "sessionToken"> = {
		accessKeyId: credentialValue(file.accessKeyId, "accessKeyId"),
		secretAccessKey: credentialValue(file.secretAccessKey, "secretAccessKey"),
	};
	if (file.sessionToken !== undefined) out.sessionToken = credentialValue(file.sessionToken, "sessionToken");
	return out;
}

async function readSigV4CredentialsFile(path: string): Promise<Pick<SigV4SignerOptions, "accessKeyId" | "secretAccessKey" | "sessionToken">> {
	let text: string;
	try {
		text = await readFile(path, "utf8");
	} catch {
		throw invalidChunkStore("signing credentialsFile cannot be read");
	}
	return parseSigV4CredentialsFile(text);
}

function readSigV4CredentialsFileSync(path: string): Pick<SigV4SignerOptions, "accessKeyId" | "secretAccessKey" | "sessionToken"> {
	let text: string;
	try {
		text = readFileSync(path, "utf8");
	} catch {
		throw invalidChunkStore("signing credentialsFile cannot be read");
	}
	return parseSigV4CredentialsFile(text);
}

type ResolvedSigV4 =
	| { fetchFn: HttpChunkStoreFetch; rotating: false }
	| { fetchFn: HttpChunkStoreFetch; rotating: true; refresh: () => Promise<void>; refreshFailed: () => boolean };

function sigV4Source(input: FileGenerationChunkStoreSpec["signing"]): ResolvedSigV4 | undefined {
	if (input === undefined) return undefined;
	if (typeof input !== "object" || input === null || Array.isArray(input)) throw invalidChunkStore("signing must be a plain object");
	if (input.kind !== "sigv4") throw invalidChunkStore(`unsupported signing kind ${JSON.stringify(String(input.kind))}`);
	for (const key of Object.keys(input)) if (!["kind", "region", "service", "accessKeyEnv", "secretKeyEnv", "sessionTokenEnv", "unsignedPayload", "credentialsFile"].includes(key)) throw invalidChunkStore(`signing has unknown field ${JSON.stringify(key)}`);
	if (typeof input.region !== "string" || !input.region) throw invalidChunkStore("signing region must be non-empty");
	if (input.service !== undefined && (typeof input.service !== "string" || !input.service)) throw invalidChunkStore("signing service must be non-empty");
	if (input.unsignedPayload !== undefined && typeof input.unsignedPayload !== "boolean") throw invalidChunkStore("signing unsignedPayload must be boolean");
	const base = {
		region: input.region,
		...(input.service === undefined ? {} : { service: input.service }),
		...(input.unsignedPayload === undefined ? {} : { unsignedPayload: input.unsignedPayload }),
	};
	if (input.credentialsFile !== undefined) {
		if (typeof input.credentialsFile !== "string" || !input.credentialsFile) throw invalidChunkStore("signing credentialsFile must be a non-empty path");
		if (input.accessKeyEnv !== undefined || input.secretKeyEnv !== undefined || input.sessionTokenEnv !== undefined) throw invalidChunkStore("signing credentialsFile cannot be combined with credential environment variables");
		let credentials = readSigV4CredentialsFileSync(input.credentialsFile);
		let refreshFailed = false;
		const credentialsFile = input.credentialsFile;
		const signerOptions = (): SigV4SignerOptions => ({ ...base, ...credentials });
		let signer = new SigV4RequestSigner(signerOptions());
		return {
			rotating: true,
			refresh: async () => {
				try {
					credentials = await readSigV4CredentialsFile(credentialsFile);
					signer = new SigV4RequestSigner(signerOptions());
					refreshFailed = false;
				} catch (error) {
					refreshFailed = true;
					throw error;
				}
			},
			refreshFailed: () => refreshFailed,
			fetchFn: async (input, init) => globalThis.fetch(input, await signer.signRequest(input, init)),
		};
	}
	if (typeof input.accessKeyEnv !== "string" || typeof input.secretKeyEnv !== "string") throw invalidChunkStore("signing accessKeyEnv and secretKeyEnv must be environment variable names");
	const accessKeyId = requiredEnv(input.accessKeyEnv, "signing access key");
	const secretAccessKey = requiredEnv(input.secretKeyEnv, "signing secret key");
	const out: SigV4SignerOptions = { accessKeyId, secretAccessKey, ...base };
	if (input.sessionTokenEnv !== undefined) {
		if (typeof input.sessionTokenEnv !== "string") throw invalidChunkStore("signing sessionTokenEnv must be an environment variable name");
		out.sessionToken = requiredEnv(input.sessionTokenEnv, "signing session token");
	}
	return { fetchFn: sigV4Fetch(out), rotating: false };
}

/** Build the external chunk-store options described by a worker-crossing file-generations spec. */
export function fileGenerationChunkStoreOptions(spec: FileGenerationChunkStoreSpec | undefined): { chunkStore?: HttpChunkStoreBackend; chunkStoreId?: string } {
	if (spec === undefined) return {};
	if (typeof spec !== "object" || spec === null || Array.isArray(spec)) throw invalidChunkStore("spec must be a plain object");
	if (spec.kind !== "http") throw invalidChunkStore(`unsupported kind ${JSON.stringify(String(spec.kind))}`);
	if (typeof spec.id !== "string" || spec.id.length === 0) throw invalidChunkStore("id must be a non-empty stable binding id");
	if (typeof spec.baseUrl !== "string") throw invalidChunkStore("baseUrl must be an absolute http(s) URL");
	let url: URL;
	try {
		url = new URL(spec.baseUrl);
	} catch {
		throw invalidChunkStore("baseUrl must be an absolute http(s) URL");
	}
	if (url.protocol !== "http:" && url.protocol !== "https:") throw invalidChunkStore("baseUrl must be an absolute http(s) URL");
	if (url.username || url.password) throw invalidChunkStore("baseUrl must not carry credentials; use headers, headerEnv or signing");
	if (spec.listObjects !== undefined && typeof spec.listObjects !== "boolean") throw invalidChunkStore("listObjects must be boolean");
	const headers = headerRecord(spec.headers, "headers");
	const envHeaders = headerRecord(spec.headerEnv, "headerEnv");
	for (const [name, envName] of Object.entries(envHeaders)) mergeHeaders(headers, { [name]: requiredEnv(envName, `header ${name}`) });
	const signing = sigV4Source(spec.signing);
	if (signing && hasAuthorization(headers)) throw invalidChunkStore("authorization is produced by SigV4 signing; remove the configured authorization header");
	const headersFile = spec.headersFile;
	let fileHeaders: Record<string, string> | undefined;
	if (headersFile !== undefined) {
		if (typeof headersFile !== "string" || !headersFile) throw invalidChunkStore("headersFile must be a non-empty path");
		fileHeaders = readHeadersFileSync(headersFile);
		const initial = { ...headers };
		mergeHeaders(initial, fileHeaders);
		if (signing && hasAuthorization(initial)) throw invalidChunkStore("authorization is produced by SigV4 signing; remove the configured authorization header");
	}
	const rotatingSigning = signing?.rotating === true;
	// The backend resolves headers immediately before fetchFn; use that hook to rotate signing credentials on the same retry.
	const refreshSigning = async (refresh: boolean) => {
		if (signing?.rotating === true && (refresh || signing.refreshFailed())) await signing.refresh();
	};
	const headerProvider = headersFile === undefined && !rotatingSigning
		? (Object.keys(headers).length ? headers : undefined)
		: async (refresh = false) => {
			await refreshSigning(refresh);
			if (headersFile !== undefined && refresh) fileHeaders = await readHeadersFile(headersFile);
			const out = { ...headers };
			if (fileHeaders !== undefined) mergeHeaders(out, fileHeaders);
			if (signing && hasAuthorization(out)) throw invalidChunkStore("authorization is produced by SigV4 signing; remove the configured authorization header");
			return out;
		};
	return {
		chunkStore: new HttpChunkStoreBackend({
			baseUrl: spec.baseUrl,
			...(spec.prefix === undefined ? {} : { prefix: spec.prefix }),
			...(spec.listObjects === undefined ? {} : { listObjects: spec.listObjects }),
			...(headerProvider ? { headers: headerProvider } : {}),
			...(headersFile === undefined && !rotatingSigning ? {} : { retryUnauthorized: true }),
			...(signing === undefined ? {} : { fetchFn: signing.fetchFn }),
			name: "file-generation-chunks-http",
		}),
		chunkStoreId: spec.id,
	};
}

export const nodeDevices: DeviceRegistry = extendDevices(coreDevices, {
	disks: {
		file: (spec: FileDiskSpec, ctx: DeviceContext) =>
			spec.snapshot && !spec.readOnly ? new CowDisk(new FileBase(spec.path), { log: ctx.log }) : new FileDisk(spec.path, { readOnly: spec.readOnly }),
		async "file-generations"(spec: FileGenerationDiskSpec, ctx: DeviceContext) {
			const template = spec.template === "bundled" ? bundledBoot(ctx.module).datadisk : spec.template;
			if (!template) throw new Error("no template (the kernel has no unkernel.datadisk section)");
			const chunkOpts = fileGenerationChunkStoreOptions(spec.chunkStore);
			const opened = await openFileGenerationDataDisk({
				dir: spec.dir,
				generation: spec.generation,
				template,
				snapshot: spec.snapshot,
				log: ctx.log,
				onError: (e) => ctx.onDiskError(ctx.index, e),
				...chunkOpts,
			});
			// Built spec disks are owned by the kernel instance, which closes them at exit.
			(opened.disk as CowDisk & { close?: () => Promise<void> }).close = opened.close;
			return opened.disk;
		},
	},
	backends: {
		direct: () => directBackend(),
	},
});
