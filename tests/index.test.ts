import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const EXIT_GRACE_MS = 500;
const loaded = vi.hoisted(() => ({ relay: false }));

vi.mock("../src/commands/relay.js", () => {
	loaded.relay = true;
	return { registerRelayCommand: () => {} };
});

let dir: string;
let configPath: string;

/** Run src/index.ts in this process until it arms its exit timer. */
async function runCli(...args: string[]) {
	const output: string[] = [];
	const write = (...values: unknown[]) => {
		output.push(values.join(" "));
	};
	vi.spyOn(console, "log").mockImplementation(write);
	vi.spyOn(console, "error").mockImplementation(write);
	vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
	process.argv = ["node", "telclaude", ...args];

	const realSetTimeout = globalThis.setTimeout;
	const exitTimer = new Promise<NodeJS.Timeout>((resolve) => {
		vi.spyOn(globalThis, "setTimeout").mockImplementation(((
			run: () => void,
			ms?: number,
			...rest: []
		) => {
			const timer = realSetTimeout(run, ms, ...rest);
			if (ms === EXIT_GRACE_MS) queueMicrotask(() => resolve(timer));
			return timer;
		}) as typeof setTimeout);
	});

	const started = await import("../src/index.js").then(
		() => true,
		(err) => {
			write(`import failed: ${String(err)}`);
			return false;
		},
	);
	const timer = started ? await exitTimer : undefined;
	const holdsProcess = timer?.hasRef();
	clearTimeout(timer);
	vi.restoreAllMocks();
	return { output: output.join("\n"), exitCode: process.exitCode, holdsProcess };
}

const originalArgv = process.argv;

beforeEach(() => {
	dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-cli-"));
	configPath = path.join(dir, "telclaude.json");
	vi.stubEnv("TELCLAUDE_DATA_DIR", dir);
	vi.stubEnv("TELCLAUDE_CONFIG", configPath);
	vi.stubEnv("TELCLAUDE_DOCKER", "0");
	loaded.relay = false;
	vi.resetModules();
});

afterEach(() => {
	vi.unstubAllEnvs();
	process.argv = originalArgv;
	process.exitCode = undefined;
	fs.rmSync(dir, { recursive: true, force: true });
});

it("runs a short command without loading the relay", async () => {
	const { output } = await runCli("--config", configPath, "sessions");

	expect(output).toContain("No sessions");
	expect(loaded.relay, "relay module loaded for `sessions`").toBe(false);
});

it("does not let the exit timer keep a finished command alive", async () => {
	const { holdsProcess } = await runCli("sessions");

	expect(holdsProcess, "exit timer holds the event loop").toBe(false);
});

it("lets only doctor run with a config that does not parse", async () => {
	fs.writeFileSync(configPath, "{\n  security: { profile: 'strict', }}\n}");

	const doctor = await runCli("doctor");
	expect(doctor.output).toContain("config failed to parse");
	expect(doctor.output).toContain(`${configPath} is not valid JSON5`);
	expect(doctor.output).toContain("line 3, column 1");
	expect(doctor.exitCode).toBe(1);

	for (const command of [["sessions"], ["hermes", "doctor"]]) {
		vi.resetModules();
		process.exitCode = undefined;
		const refused = await runCli(...command);
		expect(refused.output).toBe(
			`Error: ${configPath} is not valid JSON5: invalid character '}' at line 3, column 1`,
		);
		expect(refused.exitCode).toBe(1);
	}
});
