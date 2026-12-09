// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for js/node/update-check.ts with an injected registry fetch.
//
//   node --test test/update-check.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { UPDATE_CHECK_CACHE_MS, checkForUpdate, compareVersions } from "../js/node/update-check.ts";

function tempFile(): { dir: string; file: string; cleanup: () => void } {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-update-test-"));
	return { dir, file: path.join(dir, "update-check.json"), cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const packument = (latest: string) => ({ "dist-tags": { latest } });
const response = (latest: string, status = 200) => new Response(JSON.stringify(packument(latest)), { status });

test("compareVersions follows semver precedence, including release over prerelease", () => {
	assert.equal(compareVersions("0.3.0-261208-e33fa0c", "0.3.0-261207-8a09fc1"), 1);
	assert.equal(compareVersions("0.3.0", "0.3.0-261208-e33fa0c"), 1);
	assert.equal(compareVersions("0.3.0-261208-e33fa0c", "0.3.0"), -1);
	assert.equal(compareVersions("0.4.0", "0.3.9"), 1);
	assert.equal(compareVersions("1.0.0-alpha", "1.0.0-alpha.1"), -1);
	assert.equal(compareVersions("not-semver", "1.0.0"), undefined);
});

test("a fresh cache avoids the network and reports an update", async () => {
	const { file, cleanup } = tempFile();
	try {
		writeFileSync(file, JSON.stringify({ schemaVersion: 1, checkedAt: 1000, latest: "0.3.0-261208-e33fa0c" }));
		const got = await checkForUpdate({
			currentVersion: "0.3.0-261207-8a09fc1",
			cacheFile: file,
			now: () => 1000 + UPDATE_CHECK_CACHE_MS - 1,
			fetchFn: () => { throw new Error("network must not be used"); },
		});
		assert.deepEqual(got, {
			currentVersion: "0.3.0-261207-8a09fc1",
			latestVersion: "0.3.0-261208-e33fa0c",
			updateAvailable: true,
			source: "cache",
		});
	} finally {
		cleanup();
	}
});

test("a network check writes the cache and compares the latest dist-tag", async () => {
	const { file, cleanup } = tempFile();
	try {
		const got = await checkForUpdate({
			currentVersion: "0.3.0-261207-8a09fc1",
			cacheFile: file,
			now: () => 123456,
			fetchFn: async () => response("0.3.0-261208-e33fa0c"),
		});
		assert.equal(got?.updateAvailable, true);
		assert.equal(got?.source, "network");
		assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { schemaVersion: 1, checkedAt: 123456, latest: "0.3.0-261208-e33fa0c" });
	} finally {
		cleanup();
	}
});

test("current versions produce no update", async () => {
	const { file, cleanup } = tempFile();
	try {
		const got = await checkForUpdate({
			currentVersion: "0.3.0",
			cacheFile: file,
			fetchFn: async () => response("0.3.0-261208-e33fa0c"),
		});
		assert.equal(got?.updateAvailable, false);
	} finally {
		cleanup();
	}
});

test("network failure falls back to a stale cache", async () => {
	const { file, cleanup } = tempFile();
	try {
		writeFileSync(file, JSON.stringify({ schemaVersion: 1, checkedAt: 1, latest: "0.3.0-261208-e33fa0c" }));
		const got = await checkForUpdate({
			currentVersion: "0.3.0-261207-8a09fc1",
			cacheFile: file,
			now: () => 1 + UPDATE_CHECK_CACHE_MS,
			fetchFn: async () => { throw new Error("offline"); },
		});
		assert.equal(got?.updateAvailable, true);
		assert.equal(got?.source, "stale-cache");
	} finally {
		cleanup();
	}
});

test("invalid packuments, cache files and versions fail closed", async () => {
	const { file, cleanup } = tempFile();
	try {
		writeFileSync(file, "not json");
		assert.equal(await checkForUpdate({
			currentVersion: "0.3.0-261207-8a09fc1",
			cacheFile: file,
			fetchFn: async () => new Response(JSON.stringify({ nope: true }), { status: 200 }),
		}), undefined);
		assert.equal(await checkForUpdate({ currentVersion: "dev", cacheFile: file, fetchFn: async () => response("0.3.0") }), undefined);
	} finally {
		cleanup();
	}
});
