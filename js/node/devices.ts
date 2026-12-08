// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The Node device kinds (core/devices.ts): "file" disks and "direct"
// networking over host sockets. Used by the Node platform on the caller's
// thread and by the kernel worker (worker-entry.ts).

import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { coreDevices, extendDevices, type DeviceContext, type DeviceRegistry, type FileDiskSpec, type FileGenerationChunkStoreSpec, type FileGenerationDiskSpec } from "../core/devices.ts";
import { CowDisk } from "../core/block.ts";
import { HttpChunkStoreBackend } from "../core/chunk-store-http.ts";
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
	if (url.username || url.password) throw invalidChunkStore("baseUrl must not carry credentials; use headers or headerEnv");
	const headers = headerRecord(spec.headers, "headers");
	const envHeaders = headerRecord(spec.headerEnv, "headerEnv");
	for (const [name, envName] of Object.entries(envHeaders)) {
		if (!envName || envName.includes("=")) throw invalidChunkStore(`header ${name} has an invalid environment variable name`);
		const value = process.env[envName];
		if (value === undefined) throw invalidChunkStore(`header ${name} needs environment variable ${envName}`);
		if (/[\r\n]/.test(value)) throw invalidChunkStore(`header ${name} has an invalid value`);
		mergeHeaders(headers, { [name]: value });
	}
	const headersFile = spec.headersFile;
	let fileHeaders: Record<string, string> | undefined;
	if (headersFile !== undefined) {
		if (typeof headersFile !== "string" || !headersFile) throw invalidChunkStore("headersFile must be a non-empty path");
		fileHeaders = readHeadersFileSync(headersFile);
		mergeHeaders({ ...headers }, fileHeaders);
	}
	const headerProvider = headersFile === undefined
		? (Object.keys(headers).length ? headers : undefined)
		: async (refresh = false) => {
			if (refresh) fileHeaders = await readHeadersFile(headersFile);
			const out = { ...headers };
			mergeHeaders(out, fileHeaders!);
			return out;
		};
	return {
		chunkStore: new HttpChunkStoreBackend({
			baseUrl: spec.baseUrl,
			...(spec.prefix === undefined ? {} : { prefix: spec.prefix }),
			...(headerProvider ? { headers: headerProvider } : {}),
			...(headersFile === undefined ? {} : { retryUnauthorized: true }),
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
