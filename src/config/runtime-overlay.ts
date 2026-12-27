import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";

import { getChildLogger } from "../logging.js";
import {
	deepMerge,
	isPlainObject,
	pickRuntimeState,
	readConfigObject,
	resetConfigCache,
} from "./config.js";
import { resolveConfigPath, resolveRuntimeConfigPath } from "./path.js";

const logger = getChildLogger({ module: "runtime-overlay" });

/** Deep enough for security.permissions.users, whose own keys are chat ids and must not be logged. */
const MAX_LOGGED_KEY_DEPTH = 3;

/** Providers and private endpoints now in effect: the policy file, replaced by the overlay where set. */
export function readRuntimeState(): Record<string, unknown> {
	const policy = readConfigObject(resolveConfigPath()) ?? {};
	const overlay = readConfigObject(resolveRuntimeConfigPath()) ?? {};
	return deepMerge(pickRuntimeState(policy), pickRuntimeState(overlay));
}

/** Store the arrays in `patch`. Ignored keys stay in the file, so a return to an older version still works. */
export function updateRuntimeOverlay(patch: Record<string, unknown>): void {
	const overlay = readConfigObject(resolveRuntimeConfigPath()) ?? {};
	writeOverlay(deepMerge(overlay, pickRuntimeState(patch)));
}

/**
 * Older versions saved a copy of the whole policy in the overlay. loadConfig() ignores it; say which
 * settings now follow the policy file instead. Logs key names only.
 */
export function warnAboutIgnoredOverlayKeys(): void {
	const overlayPath = resolveRuntimeConfigPath();
	let changedKeys: string[];
	try {
		const overlay = readConfigObject(overlayPath) ?? {};
		const policy = readConfigObject(resolveConfigPath()) ?? {};
		changedKeys = differingKeys(overlay, deepMerge(policy, pickRuntimeState(overlay)));
	} catch {
		return; // loadConfig() reports a broken file.
	}
	if (changedKeys.length === 0) return;
	logger.warn(
		{ overlayPath, changedKeys },
		"the runtime overlay holds old policy copies that are ignored; changedKeys follow the policy file",
	);
}

function writeOverlay(overlay: Record<string, unknown>): void {
	const overlayPath = resolveRuntimeConfigPath();
	fs.mkdirSync(path.dirname(overlayPath), { recursive: true });
	const tmpPath = `${overlayPath}.tmp.${process.pid}.${Date.now()}`;
	fs.writeFileSync(tmpPath, JSON.stringify(overlay, null, 2), "utf8");
	fs.renameSync(tmpPath, overlayPath);
	resetConfigCache();
}

function differingKeys(
	overlay: Record<string, unknown>,
	policy: Record<string, unknown>,
	parents: string[] = [],
): string[] {
	return Object.entries(overlay).flatMap(([key, value]) => {
		const keyPath = [...parents, key];
		const policyValue = policy[key];
		if (isDeepStrictEqual(value, policyValue)) return [];
		if (isPlainObject(value) && keyPath.length < MAX_LOGGED_KEY_DEPTH) {
			return differingKeys(value, isPlainObject(policyValue) ? policyValue : {}, keyPath);
		}
		return [keyPath.join(".")];
	});
}
