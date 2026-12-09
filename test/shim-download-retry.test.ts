// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The first-use install shim's download retry behavior, with a fake wget
// serving a truncated then complete opencode tarball. No kernel, no network.
//
//   node --test test/shim-download-retry.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kw-shim-retry-"));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const pkg = path.join(tmp, "pkg", "package", "bin");
fs.mkdirSync(pkg, { recursive: true });
fs.copyFileSync("/bin/true", path.join(pkg, "opencode"));
fs.chmodSync(path.join(pkg, "opencode"), 0o755);
const tarball = path.join(tmp, "opencode.tgz");
execFileSync("/usr/bin/tar", ["-czf", tarball, "package"], { cwd: path.join(tmp, "pkg") });

const fakebin = path.join(tmp, "fakebin");
fs.mkdirSync(fakebin);
fs.writeFileSync(path.join(fakebin, "wget"), `#!/bin/sh
n=0
[ -f "$FAKE_WGET_COUNT" ] && n=$(cat "$FAKE_WGET_COUNT")
n=$((n + 1))
echo "$n" > "$FAKE_WGET_COUNT"
if [ "$FAKE_WGET_MODE" = broken ]; then
	head -c 17 "$FAKE_WGET_TARBALL"
	exit 1
fi
if [ "$FAKE_WGET_MODE" = flaky ] && [ "$n" = 1 ]; then
	head -c 17 "$FAKE_WGET_TARBALL"
	exit 1
fi
cat "$FAKE_WGET_TARBALL"
`);
fs.chmodSync(path.join(fakebin, "wget"), 0o755);

const shim = path.join(tmp, "opencode");
fs.copyFileSync(new URL("../guest/base/rootfs/usr/lib/kw/shim", import.meta.url).pathname, shim);
fs.chmodSync(shim, 0o755);

function runInstall(name: string, mode: "flaky" | "broken", attempts?: string) {
	const home = path.join(tmp, `home-${name}`);
	const count = path.join(tmp, `count-${name}`);
	fs.mkdirSync(home, { recursive: true });
	const result = spawnSync("/usr/bin/bash", [shim], {
		encoding: "utf8",
		env: {
			...process.env,
			HOME: home,
			PATH: `${fakebin}:/usr/bin:/bin`,
			FAKE_WGET_COUNT: count,
			FAKE_WGET_MODE: mode,
			FAKE_WGET_TARBALL: tarball,
			KW_OPENCODE_VERSION: "2.5.0",
			...(attempts === undefined ? {} : { KW_SHIM_DOWNLOAD_ATTEMPTS: attempts }),
		},
	});
	const calls = fs.existsSync(count) ? Number(fs.readFileSync(count, "utf8").trim()) : 0;
	return { home, result, calls };
}

function leftovers(home: string): string[] {
	const out: string[] = [];
	const walk = (dir: string) => {
		for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
			const file = path.join(dir, entry.name);
			if (entry.name.includes("kw-part")) out.push(file);
			if (entry.isDirectory()) walk(file);
		}
	};
	if (fs.existsSync(home)) walk(home);
	return out;
}

test("first-use shim retries a truncated download once and refuses repeated failure cleanly", () => {
	const flaky = runInstall("flaky", "flaky");
	assert.equal(flaky.result.status, 0, flaky.result.stderr);
	assert.equal(flaky.calls, 2);
	assert.match(flaky.result.stderr, /download failed; retrying \(2\/2\)/);
	assert.ok(fs.existsSync(path.join(flaky.home, ".opencode", "bin", "opencode")));
	assert.ok(fs.lstatSync(path.join(flaky.home, ".local", "bin", "opencode")).isSymbolicLink());
	assert.deepEqual(leftovers(flaky.home), []);

	const broken = runInstall("broken", "broken");
	assert.equal(broken.result.status, 127);
	assert.equal(broken.calls, 2);
	assert.match(broken.result.stderr, /download failed: https:\/\/registry\.npmjs\.org\//);
	assert.ok(!fs.existsSync(path.join(broken.home, ".opencode", "bin", "opencode")));
	assert.deepEqual(leftovers(broken.home), []);

	const one = runInstall("one", "broken", "1");
	assert.equal(one.result.status, 127);
	assert.equal(one.calls, 1);
	assert.doesNotMatch(one.result.stderr, /retrying/);
	assert.deepEqual(leftovers(one.home), []);

	const invalid = runInstall("invalid", "broken", "0");
	assert.equal(invalid.result.status, 127);
	assert.equal(invalid.calls, 0);
	assert.match(invalid.result.stderr, /unexpected KW_SHIM_DOWNLOAD_ATTEMPTS '0'/);
});
