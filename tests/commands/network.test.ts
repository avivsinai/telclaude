import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Command } from "commander";
import { afterEach, expect, it, vi } from "vitest";
import { registerNetworkCommand } from "../../src/commands/network.js";
import { resetConfigPath, setConfigPath } from "../../src/config/path.js";

vi.mock("../../src/logging.js", () => ({
	getChildLogger: () => ({ debug: vi.fn(), error: vi.fn(), info: vi.fn(), warn: vi.fn() }),
}));

afterEach(() => {
	resetConfigPath();
	vi.restoreAllMocks();
});

it("network add leaves a policy file that it cannot parse as it is", async () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-network-"));
	const configPath = path.join(dir, "telclaude.json");
	const policy = "{ security: { profile: 'strict' }, telegram: { allowedChats: [1] ";
	fs.writeFileSync(configPath, policy);
	setConfigPath(configPath);
	vi.spyOn(console, "log").mockImplementation(() => {});
	vi.spyOn(console, "error").mockImplementation(() => {});
	const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);

	const program = new Command();
	registerNetworkCommand(program);
	await program.parseAsync(["network", "add", "nas", "--host", "192.168.1.5"], { from: "user" });

	expect(fs.readFileSync(configPath, "utf8"), "policy file after network add").toBe(policy);
	expect(exit).toHaveBeenCalledWith(1);
	fs.rmSync(dir, { recursive: true, force: true });
});
