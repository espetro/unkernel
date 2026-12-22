// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Measure the Minecraft shortcut's first-run install cost, pipx versus uv,
// on the emulated CPU: the upstream #409 motivation. Not part of node --test
// suites; run by hand:
//
//   node test/mc-install-probe.mjs
//
// Boots the Debian distro image with the default user-mode network and times,
// inside the guest: the apt python3/pipx setup the pipx path needs, the pipx
// portablemc install itself, the first-use uv shim download, and the uv tool
// install of the same package. Prints one JSON object per step on stdout.
import { mkdtempSync, rmSync, readFileSync, existsSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, NetStack, directBackend } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const kernelFile = path.join(root, "vendor/build/bundle/unkernel.wasm");
if (!existsSync(kernelFile)) {
	console.error(`no ${kernelFile} (kernel/build.sh base)`);
	process.exit(2);
}
const distroFile = path.join(root, "vendor/build/distro/debian.erofs");
if (!existsSync(distroFile)) {
	console.error(`no ${distroFile} (kernel/build.sh distro debian)`);
	process.exit(2);
}
const tmp = mkdtempSync(path.join(tmpdir(), "unkernel-mc-probe-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
const distroCopy = path.join(tmp, "debian.erofs");
copyFileSync(distroFile, distroCopy);

const module = await WebAssembly.compile(readFileSync(kernelFile));
const vm = await createKernel({
	kernel: module,
	memoryMiB: 1024,
	distro: distroCopy,
	net: new NetStack({ backend: directBackend() }),
	log: () => {},
});

const step = async (name, cmd, timeoutMs = 20 * 60 * 1000) => {
	const start = Date.now();
	const r = await vm.exec("sh", ["-c", cmd], { timeout: timeoutMs, user: "root" });
	const wallMs = Date.now() - start;
	const out = { step: name, exitCode: r.exitCode, wallMs, tail: (r.stdout + r.stderr).trim().split("\n").slice(-4) };
	console.log(JSON.stringify(out));
	return r.exitCode === 0;
};

try {
	const ok = await step("apt-update+install-python3-pipx", "export DEBIAN_FRONTEND=noninteractive; apt-get update -q </dev/null && apt-get install -y -o Dpkg::Options::=--force-confold python3 python3-venv python3-pip pipx </dev/null");
	if (ok) {
		await step("pipx-install-portablemc", 'pipx install --force "portablemc<5" </dev/null');
		await step("uv-shim-first-use", "su user -c 'uv --version' </dev/null");
		await step("uv-tool-install-portablemc", 'su user -c \'uv tool install --force "portablemc<5"\' </dev/null');
	}
	vm.write("\npoweroff\n");
	await vm.exited;
} catch (e) {
	console.error("probe failed:", e.message);
	process.exitCode = 1;
}
