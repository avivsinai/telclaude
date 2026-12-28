import { Command } from "commander";
import { afterEach, expect, it, vi } from "vitest";
import { registerSetupBraveCommand } from "../../src/commands/setup-brave.js";
import { registerSetupOpenAICommand } from "../../src/commands/setup-openai.js";
import { getSecret, storeSecret } from "../../src/secrets/index.js";

const { log, vault } = vi.hoisted(() => ({
	log: vi.fn(),
	vault: { store: vi.fn(), getSecret: vi.fn(), delete: vi.fn() },
}));

vi.mock("../../src/logging.js", () => ({
	getChildLogger: () => ({ debug: log, info: log, warn: log, error: log }),
}));
vi.mock("../../src/crypto/keytar-store.js", () => ({
	KeytarStore: class {
		has = async () => false;
		store = async () => {};
		get = async () => "fallback";
	},
}));
vi.mock("../../src/vault-daemon/client.js", () => ({
	isVaultAvailable: async () => true,
	getVaultClient: () => vault,
}));
vi.mock("../../src/vault-daemon/index.js", () => ({}));
vi.mock("../../src/services/openai-client.js", () => ({ clearOpenAICache: vi.fn() }));

afterEach(() => {
	vi.restoreAllMocks();
	log.mockClear();
});

it("keeps secret identifiers and provider errors out of storage logs", async () => {
	const failure = new Error("private provider detail");
	vault.store.mockResolvedValueOnce({ ok: true }).mockRejectedValueOnce(failure);
	vault.getSecret.mockRejectedValueOnce(failure);
	await storeSecret("private identifier", "private value");
	await storeSecret("private identifier", "private value");
	expect(await getSecret("private identifier")).toBe("fallback");
	expect(JSON.stringify(log.mock.calls)).not.toContain("private");
});

it.each([
	["setup-openai", registerSetupOpenAICommand],
	["setup-brave", registerSetupBraveCommand],
] as const)(
	"%s reports a failed deletion without echoing the provider error",
	async (name, register) => {
		const program = new Command();
		register(program);
		vault.delete.mockRejectedValueOnce(new Error("private provider detail"));
		const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
		vi.spyOn(process, "exit").mockImplementation((code) => {
			throw new Error(`exit ${code}`);
		});
		await expect(program.parseAsync([name, "--delete"], { from: "user" })).rejects.toThrow(
			"exit 1",
		);
		expect(stderr).toHaveBeenCalledWith(expect.stringContaining("Error:"));
		expect(JSON.stringify([stderr.mock.calls, log.mock.calls])).not.toContain(
			"private provider detail",
		);
	},
);
