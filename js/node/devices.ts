// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The Node device kinds (core/devices.ts): "file" disks and "direct"
// networking over host sockets. Used by the Node platform on the caller's
// thread and by the kernel worker (worker-entry.ts).

import { coreDevices, extendDevices, type DeviceContext, type DeviceRegistry, type FileDiskSpec, type FileGenerationDiskSpec } from "../core/devices.ts";
import { CowDisk } from "../core/block.ts";
import { FileBase, FileDisk } from "./disk.ts";
import { openFileGenerationDataDisk } from "./generation-disk.ts";
import { bundledBoot } from "../core/kernel.ts";
import { directBackend } from "./net.ts";

export const nodeDevices: DeviceRegistry = extendDevices(coreDevices, {
	disks: {
		file: (spec: FileDiskSpec, ctx: DeviceContext) =>
			spec.snapshot && !spec.readOnly ? new CowDisk(new FileBase(spec.path), { log: ctx.log }) : new FileDisk(spec.path, { readOnly: spec.readOnly }),
		async "file-generations"(spec: FileGenerationDiskSpec, ctx: DeviceContext) {
			const template = spec.template === "bundled" ? bundledBoot(ctx.module).datadisk : spec.template;
			if (!template) throw new Error("no template (the kernel has no unkernel.datadisk section)");
			const opened = await openFileGenerationDataDisk({
				dir: spec.dir,
				generation: spec.generation,
				template,
				snapshot: spec.snapshot,
				log: ctx.log,
				onError: (e) => ctx.onDiskError(ctx.index, e),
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
