import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

let dir: string;

const writeConfig = (name: string, logging: { level: string; file: string }) => {
	const file = path.join(dir, name);
	fs.writeFileSync(file, JSON.stringify({ logging: { ...logging, file: path.join(dir, logging.file) } }));
	return file;
};

const messages = (name: string) =>
	fs
		.readFileSync(path.join(dir, name), "utf8")
		.split("\n")
		.filter(Boolean)
		.map((line) => (JSON.parse(line) as { msg: string }).msg);

beforeEach(() => {
	dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-logging-"));
	vi.stubEnv("TELCLAUDE_DATA_DIR", dir);
	vi.stubEnv("TELCLAUDE_DOCKER", "0");
	vi.resetModules();
});

afterEach(() => {
	vi.unstubAllEnvs();
	fs.rmSync(dir, { recursive: true, force: true });
});

it("moves module loggers to the file and level of a config that is selected later", async () => {
	vi.stubEnv("TELCLAUDE_CONFIG", writeConfig("default.json", { level: "warn", file: "default.log" }));
	const { closeLogger, getChildLogger, getLogger } = await import("../src/logging.js");
	const { setConfigPath } = await import("../src/config/path.js");
	const moduleLogger = getChildLogger({ module: "test" });
	moduleLogger.info("below the default level");
	moduleLogger.warn("before --config");

	setConfigPath(writeConfig("other.json", { level: "debug", file: "other.log" }));
	getLogger();

	expect(() => moduleLogger.warn("after --config"), "module logger write").not.toThrow();
	moduleLogger.debug("debug after --config");
	closeLogger();
	expect(messages("default.log")).toEqual(["before --config"]);
	expect(messages("other.log")).toEqual(["after --config", "debug after --config"]);
});
