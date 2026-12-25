import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

/** A media tool that answers `-version` and ffprobe, and hangs on the frame extraction. */
const spawn = vi.hoisted(() => vi.fn());
vi.mock("node:child_process", async (importOriginal) => ({
	...(await importOriginal<object>()),
	spawn,
}));
vi.mock("../../src/config/config.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	loadConfig: () => ({ videoProcessing: { enabled: true } }),
}));

let tempDir: string;

beforeEach(() => {
	tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-video-"));
	vi.stubEnv("TELCLAUDE_DATA_DIR", tempDir);
	vi.stubEnv("TELCLAUDE_MEDIA_INBOX_DIR", path.join(tempDir, "inbox"));
	vi.stubEnv("TELCLAUDE_MEDIA_OUTBOX_DIR", path.join(tempDir, "outbox"));
	vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	spawn.mockImplementation((_command, args: string[], options?: SpawnLimits) => {
		const proc = Object.assign(new EventEmitter(), {
			stdout: new EventEmitter(),
			stderr: new EventEmitter(),
		});
		if (args.includes("-frames:v")) {
			// Like Node: `timeout` kills the process with `killSignal`. SIGTERM does not stop a hung one.
			if (options?.timeout && options.killSignal === "SIGKILL") {
				setTimeout(() => proc.emit("close", null, "SIGKILL"), options.timeout);
			}
		} else {
			queueMicrotask(() => {
				proc.stdout.emit("data", "12.5\n");
				proc.emit("close", 0, null);
			});
		}
		return proc;
	});
});

type SpawnLimits = { timeout?: number; killSignal?: string };

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllEnvs();
	fs.rmSync(tempDir, { recursive: true, force: true });
});

it("stops an ffmpeg that hangs, so the chat session is not blocked for ever", async () => {
	const { processVideo } = await import("../../src/services/video-processor.js");
	const video = path.join(tempDir, "clip.mp4");
	fs.writeFileSync(video, "bytes");
	let outcome = "still running";
	processVideo(video).then(
		() => (outcome = "done"),
		(error) => (outcome = String(error)),
	);
	await vi.waitFor(() =>
		expect(spawn.mock.calls.some(([, args]) => args.includes("-frames:v"))).toBe(true),
	);

	await vi.advanceTimersByTimeAsync(60_000);
	await vi.waitFor(() => expect(outcome).toContain("SIGKILL"));
});
