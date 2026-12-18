import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;

let resetDatabase: typeof import("../../src/storage/db.js").resetDatabase;
let clearChatModelPreference: typeof import("../../src/config/model-preferences.js").clearChatModelPreference;
let setChatModelPreference: typeof import("../../src/config/model-preferences.js").setChatModelPreference;
let resolveModelRoute: typeof import("../../src/config/model-routing.js").resolveModelRoute;
let assertExecutableModelId: typeof import("../../src/config/model-routing.js").assertExecutableModelId;

describe("model routing", () => {
	let tempDir: string;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-model-routing-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;

		({ resetDatabase } = await import("../../src/storage/db.js"));
		resetDatabase();
		({ clearChatModelPreference, setChatModelPreference } = await import(
			"../../src/config/model-preferences.js"
		));
		({ assertExecutableModelId, resolveModelRoute } = await import(
			"../../src/config/model-routing.js"
		));
	});

	afterEach(() => {
		resetDatabase();
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) {
			delete process.env.TELCLAUDE_DATA_DIR;
		} else {
			process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
		}
	});

	it("uses the Hermes default with no preference", () => {
		clearChatModelPreference(123);

		expect(resolveModelRoute(123)).toEqual({
			effectiveProviderId: "fleet-gateway",
			fallbackState: "default",
			detail: "Hermes default",
		});
	});

	it("passes executable fleet-gateway preferences through", () => {
		setChatModelPreference({
			chatId: 123,
			providerId: "fleet-gateway",
			modelId: "local-qwen4",
		});

		expect(resolveModelRoute(123)).toEqual(
			expect.objectContaining({
				effectiveProviderId: "fleet-gateway",
				effectiveModel: "local-qwen4",
				fallbackState: "override",
			}),
		);
	});

	it("falls back to Hermes default for catalog-only providers", () => {
		setChatModelPreference({
			chatId: 123,
			providerId: "openai",
			modelId: "gpt-5",
		});

		const route = resolveModelRoute(123);
		expect(route.effectiveModel).toBeUndefined();
		expect(route).toEqual(
			expect.objectContaining({
				effectiveProviderId: "fleet-gateway",
				fallbackState: "fallback",
				requestedProviderId: "openai",
				requestedModelId: "gpt-5",
			}),
		);
	});

	it("falls back for catalog-only Anthropic preferences", () => {
		setChatModelPreference({
			chatId: 123,
			providerId: "anthropic",
			modelId: "claude-sonnet-4-5-20250929",
		});

		const route = resolveModelRoute(123);
		expect(route.effectiveModel).toBeUndefined();
		expect(route.fallbackState).toBe("fallback");
		expect(route.detail).toContain("ignored preference anthropic:claude-sonnet-4-5-20250929");
	});

	it("uses profile default model when there is no chat preference", () => {
		const route = resolveModelRoute(123, {
			profile: {
				id: "engineer",
				label: "Engineer",
				implicit: false,
				defaultModel: {
					providerId: "fleet-gateway",
					modelId: "local-qwen4",
				},
			},
		});

		expect(route).toEqual(
			expect.objectContaining({
				effectiveModel: "local-qwen4",
				fallbackState: "profile",
				profileId: "engineer",
			}),
		);
	});

	it("lets executable chat preferences override profile defaults", () => {
		setChatModelPreference({
			chatId: 123,
			providerId: "fleet-gateway",
			modelId: "local-qwen4",
		});

		const route = resolveModelRoute(123, {
			profile: {
				id: "engineer",
				label: "Engineer",
				implicit: false,
				defaultModel: {
					providerId: "openai",
					modelId: "gpt-5",
				},
			},
		});

		expect(route).toEqual(
			expect.objectContaining({
				effectiveModel: "local-qwen4",
				fallbackState: "override",
			}),
		);
	});

	it("falls through stale chat preferences to a valid profile default", () => {
		setChatModelPreference({
			chatId: 123,
			providerId: "openai",
			modelId: "gpt-5",
		});

		const route = resolveModelRoute(123, {
			profile: {
				id: "engineer",
				label: "Engineer",
				implicit: false,
				defaultModel: {
					providerId: "fleet-gateway",
					modelId: "local-qwen4",
				},
			},
		});

		expect(route.effectiveModel).toBe("local-qwen4");
		expect(route.fallbackState).toBe("fallback");
		expect(route.detail).toContain("ignored preference openai:gpt-5");
		expect(route.detail).toContain("profile default fleet-gateway:local-qwen4");
	});

	it("degrades to Hermes default when profile default is not executable", () => {
		const route = resolveModelRoute(123, {
			profile: {
				id: "engineer",
				label: "Engineer",
				implicit: false,
				defaultModel: {
					providerId: "openai",
					modelId: "gpt-5",
				},
			},
		});

		expect(route.effectiveModel).toBeUndefined();
		expect(route.fallbackState).toBe("fallback");
		expect(route.detail).toContain("ignored profile openai:gpt-5");
	});

	it("rejects non-executable model IDs", () => {
		expect(assertExecutableModelId("local-qwen4")).toBe("local-qwen4");
		expect(() => assertExecutableModelId("claude-haiku-4-5-20251001")).toThrow(/not executable/);
		expect(() => assertExecutableModelId("gpt-5")).toThrow(/not executable/);
	});
});
