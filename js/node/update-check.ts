// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The CLI's small npm update check. It is deliberately not a self-updater:
// pnpm/npm/dlx owns the installed files, so this only compares the running
// package version with the registry's latest dist-tag and prints the update
// command. Network and cache failures are invisible to the boot path.

import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

export const UPDATE_CHECK_CACHE_MS = 24 * 60 * 60 * 1000;
export const UPDATE_CHECK_URL = "https://registry.npmjs.org/unkernel";

export interface UpdateCheckResult {
	currentVersion: string;
	latestVersion: string;
	updateAvailable: boolean;
	source: "cache" | "stale-cache" | "network";
}

export interface UpdateCheckOptions {
	currentVersion: string;
	cacheFile: string;
	/** Check the network even when the cache is fresh (the CLI's explicit --update-check). */
	force?: boolean;
	/** Fetch timeout, default 1200 ms for the nonblocking automatic check. */
	timeoutMs?: number;
	/** Registry fetch injection for tests. */
	fetchFn?: typeof fetch;
	/** Clock injection for tests, milliseconds since the epoch. */
	now?: () => number;
	/** External cancellation; a cancelled check produces no result. */
	signal?: AbortSignal;
}

interface ParsedVersion {
	core: [number, number, number];
	prerelease: string[];
}

const VERSION_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseVersion(input: string): ParsedVersion | undefined {
	const m = VERSION_RE.exec(input);
	if (!m) return undefined;
	return {
		core: [Number(m[1]), Number(m[2]), Number(m[3])],
		prerelease: m[4] === undefined ? [] : m[4].split("."),
	};
}

function compareIdentifier(a: string, b: string): number {
	const an = /^\d+$/.test(a), bn = /^\d+$/.test(b);
	if (an && bn) return Number(a) === Number(b) ? 0 : Number(a) < Number(b) ? -1 : 1;
	if (an !== bn) return an ? -1 : 1;
	return a === b ? 0 : a < b ? -1 : 1;
}

/** Compare two semver versions, ignoring build metadata; undefined when either is not semver. */
export function compareVersions(a: string, b: string): number | undefined {
	const av = parseVersion(a), bv = parseVersion(b);
	if (!av || !bv) return undefined;
	for (let i = 0; i < 3; i++) if (av.core[i] !== bv.core[i]) return av.core[i]! < bv.core[i]! ? -1 : 1;
	if (!av.prerelease.length && !bv.prerelease.length) return 0;
	if (!av.prerelease.length) return 1;
	if (!bv.prerelease.length) return -1;
	for (let i = 0; i < Math.max(av.prerelease.length, bv.prerelease.length); i++) {
		if (av.prerelease[i] === undefined) return -1;
		if (bv.prerelease[i] === undefined) return 1;
		const cmp = compareIdentifier(av.prerelease[i]!, bv.prerelease[i]!);
		if (cmp) return cmp;
	}
	return 0;
}

interface UpdateCache {
	schemaVersion: 1;
	checkedAt: number;
	latest: string;
}

function readCache(cacheFile: string): UpdateCache | undefined {
	try {
		const input: unknown = JSON.parse(readFileSync(cacheFile, "utf8"));
		if (typeof input !== "object" || input === null || Array.isArray(input)) return undefined;
		const cache = input as Record<string, unknown>;
		if (cache.schemaVersion !== 1 || typeof cache.checkedAt !== "number" || !Number.isFinite(cache.checkedAt) || typeof cache.latest !== "string") return undefined;
		if (!parseVersion(cache.latest)) return undefined;
		return { schemaVersion: 1, checkedAt: cache.checkedAt, latest: cache.latest };
	} catch {
		return undefined;
	}
}

function writeCache(cacheFile: string, cache: UpdateCache): void {
	try {
		mkdirSync(path.dirname(cacheFile), { recursive: true });
		const tmp = `${cacheFile}.${process.pid}.tmp`;
		writeFileSync(tmp, `${JSON.stringify(cache)}\n`);
		renameSync(tmp, cacheFile);
	} catch {}
}

function result(currentVersion: string, latestVersion: string, source: UpdateCheckResult["source"]): UpdateCheckResult | undefined {
	const cmp = compareVersions(latestVersion, currentVersion);
	if (cmp === undefined) return undefined;
	return { currentVersion, latestVersion, updateAvailable: cmp > 0, source };
}

function latestFromPackument(input: unknown): string | undefined {
	if (typeof input !== "object" || input === null || Array.isArray(input)) return undefined;
	const tags = (input as Record<string, unknown>)["dist-tags"];
	if (typeof tags !== "object" || tags === null || Array.isArray(tags)) return undefined;
	const latest = (tags as Record<string, unknown>).latest;
	return typeof latest === "string" && parseVersion(latest) ? latest : undefined;
}

/**
 * Compare currentVersion with npm's latest dist-tag, at most once per cache
 * interval unless force. Returns undefined for invalid input, network failure,
 * refusal or cancellation: an update check must never break the CLI's boot.
 */
export async function checkForUpdate(opts: UpdateCheckOptions): Promise<UpdateCheckResult | undefined> {
	if (!parseVersion(opts.currentVersion)) return undefined;
	const now = opts.now ?? Date.now;
	const cache = readCache(opts.cacheFile);
	if (!opts.force && cache && now() - cache.checkedAt >= 0 && now() - cache.checkedAt < UPDATE_CHECK_CACHE_MS)
		return result(opts.currentVersion, cache.latest, "cache");

	const fetchFn = opts.fetchFn ?? globalThis.fetch;
	if (!fetchFn) return cache ? result(opts.currentVersion, cache.latest, "stale-cache") : undefined;
	const ctl = new AbortController();
	const timeout = setTimeout(() => ctl.abort(), opts.timeoutMs ?? 1200);
	const stop = () => ctl.abort();
	if (opts.signal) {
		if (opts.signal.aborted) stop();
		else opts.signal.addEventListener("abort", stop, { once: true });
	}
	try {
		const response = await fetchFn(UPDATE_CHECK_URL, {
			signal: ctl.signal,
			headers: { accept: "application/vnd.npm.install-v1+json" },
		});
		if (!response.ok) return cache ? result(opts.currentVersion, cache.latest, "stale-cache") : undefined;
		const latest = latestFromPackument(await response.json());
		if (!latest) return cache ? result(opts.currentVersion, cache.latest, "stale-cache") : undefined;
		writeCache(opts.cacheFile, { schemaVersion: 1, checkedAt: now(), latest });
		return result(opts.currentVersion, latest, "network");
	} catch {
		return cache ? result(opts.currentVersion, cache.latest, "stale-cache") : undefined;
	} finally {
		clearTimeout(timeout);
		opts.signal?.removeEventListener("abort", stop);
	}
}
