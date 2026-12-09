// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The first-use install shim's mirror fallback behavior, with a fake wget
// failing the mirror URL and serving a complete uv tarball upstream. No
// kernel, no network.
//
//   node --test test/shim-mirror-fallback.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kw-shim-mirror-"));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const top = "uv-aarch64-unknown-linux-gnu";
const pkg = path.join(tmp, "pkg", top);
fs.mkdirSync(pkg, { recursive: true });
for (const name of ["uv", "uvx"]) {
	fs.copyFileSync("/bin/true", path.join(pkg, name));
	fs.chmodSync(path.join(pkg, name), 0o755);
}
const tarball = path.join(tmp, "uv.tgz");
execFileSync("/usr/bin/tar", ["-czf", tarball, top], { cwd: path.join(tmp, "pkg") });

const fakebin = path.join(tmp, "fakebin");
fs.mkdirSync(fakebin);
fs.writeFileSync(path.join(fakebin, "wget"), `#!/bin/sh
url="$6"
kind=upstream
case $url in *mirror.unkernel.dev*) kind=mirror ;; esac
n=0
count="$FAKE_WGET_COUNT-$kind"
[ -f "$count" ] && n=$(cat "$count")
n=$((n + 1))
echo "$n" > "$count"
if [ "$kind" = mirror ]; then
	head -c 17 "$FAKE_WGET_TARBALL"
	exit 1
fi
cat "$FAKE_WGET_TARBALL"
`);
fs.writeFileSync(path.join(fakebin, "getent"), `#!/bin/sh
if [ "$1" = hosts ] && [ "$2" = mirror.unkernel.dev ]; then
	echo '198.51.100.10 mirror.unkernel.dev'
	exit 0
fi
exit 2
`);
fs.writeFileSync(path.join(fakebin, "uname"), `#!/bin/sh
if [ "$1" = -m ]; then
	echo aarch64
else
	/usr/bin/uname "$@"
fi
`);
for (const name of ["wget", "getent", "uname"]) fs.chmodSync(path.join(fakebin, name), 0o755);

const shim = path.join(tmp, "uv");
fs.copyFileSync(new URL("../guest/base/rootfs/usr/lib/kw/shim", import.meta.url).pathname, shim);
fs.chmodSync(shim, 0o755);

test("first-use shim falls back upstream after a broken mirror download", () => {
	const home = path.join(tmp, "home");
	fs.mkdirSync(home, { recursive: true });
	const countPrefix = path.join(tmp, "count");
	const result = spawnSync("/usr/bin/bash", [shim], {
		encoding: "utf8",
		env: {
			...process.env,
			HOME: home,
			PATH: `${fakebin}:/usr/bin:/bin`,
			FAKE_WGET_COUNT: countPrefix,
			FAKE_WGET_TARBALL: tarball,
			KW_UV_VERSION: "0.5.9",
			KW_SHIM_DOWNLOAD_ATTEMPTS: "1",
		},
	});
	assert.equal(result.status, 0, result.stderr);
	assert.match(result.stderr, /the mirror failed; from https:\/\/releases\.astral\.sh\//);
	assert.equal(fs.readFileSync(`${countPrefix}-mirror`, "utf8").trim(), "1");
	assert.equal(fs.readFileSync(`${countPrefix}-upstream`, "utf8").trim(), "1");
	assert.ok(fs.existsSync(path.join(home, ".local", "bin", "uv")));
	assert.ok(fs.existsSync(path.join(home, ".local", "bin", "uvx")));
});
