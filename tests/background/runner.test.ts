import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;

async function settle(ms = 30): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, ms));
}

function isAlive(pid = 0): boolean {
	try {
		return process.kill(pid, 0);
	} catch {
		return false;
	}
}

describe("background runner", () => {
	let tempDir: string;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-bg-runner-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		vi.resetModules();
		const { resetDatabase } = await import("../../src/storage/db.js");
		resetDatabase();
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) {
			delete process.env.TELCLAUDE_DATA_DIR;
		} else {
			process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
		}
	});

	it("spawns + completes a noop job and fires the completion hook once", async () => {
		const { createJob, startBackgroundRunner, getJob } = await import(
			"../../src/background/index.js"
		);
		const completed: string[] = [];

		const job = createJob({
			title: "noop",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: { kind: "noop", message: "all ok" },
		});

		const handle = startBackgroundRunner({
			pollIntervalMs: 10,
			onCompleted: ({ job }) => {
				completed.push(`${job.shortId}:${job.status}`);
			},
		});

		// Drive a tick explicitly; then wait briefly.
		await handle.tick();
		await settle(50);
		handle.stop();

		const finalJob = getJob(job.id);
		expect(finalJob?.status).toBe("completed");
		expect(finalJob?.result?.message).toBe("all ok");
		expect(completed).toHaveLength(1);
		expect(completed[0]).toBe(`${job.shortId}:completed`);
	});

	it("surfaces failures via the completion card (error preserved)", async () => {
		const { createJob, startBackgroundRunner, getJob } = await import(
			"../../src/background/index.js"
		);
		const failures: string[] = [];

		const job = createJob({
			title: "boom",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: { kind: "noop", fail: true, message: "intentional failure" },
		});

		const handle = startBackgroundRunner({
			pollIntervalMs: 10,
			onCompleted: ({ job }) => {
				if (job.status === "failed") failures.push(job.error ?? "<no-error>");
			},
		});
		await handle.tick();
		await settle(50);
		handle.stop();

		const final = getJob(job.id);
		expect(final?.status).toBe("failed");
		expect(final?.error).toBe("intentional failure");
		expect(failures).toEqual(["intentional failure"]);
	});

	it("dispatches Codex work-unit payloads through the codex executor slot", async () => {
		const { createJob, startBackgroundRunner, getJob } = await import(
			"../../src/background/index.js"
		);

		const job = createJob({
			title: "codex",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: {
				kind: "codex-work-unit",
				prompt: "inspect",
				sandbox: "read-only",
			},
		});

		const handle = startBackgroundRunner({
			pollIntervalMs: 10,
			executors: {
				"codex-work-unit": async (job) => ({
					ok: true,
					result: { message: `handled ${job.payload.kind}` },
				}),
			},
		});

		await handle.tick();
		await settle(50);
		handle.stop();

		const final = getJob(job.id);
		expect(final?.status).toBe("completed");
		expect(final?.result?.message).toBe("handled codex-work-unit");
	});

	it("dispatches cron-run payloads through the cron-run executor slot", async () => {
		const { createJob, startBackgroundRunner, getJob } = await import(
			"../../src/background/index.js"
		);

		const job = createJob({
			title: "cron",
			userId: "webhook:build",
			tier: "WRITE_LOCAL",
			payload: {
				kind: "cron-run",
				jobId: "cron-build",
				webhook: {
					slug: "build",
					bodyHash: "a".repeat(64),
				},
			},
		});

		const handle = startBackgroundRunner({
			pollIntervalMs: 10,
			executors: {
				"cron-run": async (job) => ({
					ok: true,
					result: { message: `handled ${job.payload.kind}` },
				}),
			},
		});

		await handle.tick();
		await settle(50);
		handle.stop();

		const final = getJob(job.id);
		expect(final?.status).toBe("completed");
		expect(final?.result?.message).toBe("handled cron-run");
	});

	it("aborts the work of a job that the operator cancels, also after a Telegram reconnect", async () => {
		const { cancelJob, createJob, startBackgroundRunner, getJob } = await import(
			"../../src/background/index.js"
		);
		const job = createJob({
			title: "slow",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: { kind: "noop" },
		});
		let workSignal: AbortSignal | undefined;
		const executors = {
			noop: (_job: unknown, signal: AbortSignal) =>
				new Promise<{ ok: boolean }>((resolve) => {
					workSignal = signal;
					signal.addEventListener("abort", () => resolve({ ok: true }));
				}),
		};
		startBackgroundRunner({ executors }).stop(); // claims the job; a reconnect stops the runner
		const handle = startBackgroundRunner({ executors });

		expect(cancelJob(job.id).transitioned).toBe(true);
		await handle.tick();
		handle.stop();

		expect(workSignal?.aborted, "the work got the cancel").toBe(true);
		await settle(0);
		expect(getJob(job.id)?.status).toBe("cancelled");
	});

	it("enforces tier gating: READ_ONLY cannot be queued via the spawn guard", async () => {
		const { ensureCanSpawn, ensureCanSpawnCodexWorkUnit, resolveCodexSandboxForTier } =
			await import("../../src/commands/background.js");

		expect(() => ensureCanSpawn("READ_ONLY")).toThrowError(/READ_ONLY/);
		expect(() => ensureCanSpawn("WRITE_LOCAL")).not.toThrow();
		expect(() => ensureCanSpawn("SOCIAL")).not.toThrow();
		expect(() => ensureCanSpawn("FULL_ACCESS")).not.toThrow();
		expect(() => ensureCanSpawnCodexWorkUnit("SOCIAL")).toThrowError(/SOCIAL/);
		expect(resolveCodexSandboxForTier("WRITE_LOCAL", "workspace-write")).toBe("read-only");
		expect(resolveCodexSandboxForTier("FULL_ACCESS", "workspace-write")).toBe("workspace-write");
	});
});

describe("processes of a background command", () => {
	let tempDir: string;
	let childPid: number | undefined;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-bg-group-"));
		childPid = undefined;
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	});

	afterEach(() => {
		vi.useRealTimers();
		if (childPid && isAlive(childPid)) process.kill(childPid, "SIGKILL");
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	/** Runs a command that writes the pid of the program that it starts to the file "child". */
	async function run(command: string, signal: AbortSignal): Promise<void> {
		const { defaultCommandExecutor } = await import("../../src/background/index.js");
		void defaultCommandExecutor(
			{ id: "job", payload: { kind: "command", command, cwd: tempDir } } as never,
			signal,
		);
		await vi.waitFor(() => {
			childPid = Number(fs.readFileSync(path.join(tempDir, "child"), "utf8"));
			expect(childPid).toBeGreaterThan(0);
		});
	}

	it.each([
		{ ignores: "shell and its child", command: "trap '' TERM; sleep 60 & echo $! >child; wait" },
		{ ignores: "child", command: "(trap '' TERM; exec sleep 60) & echo $! >child; wait" },
	])("end 5 s after the abort although this ignores SIGTERM: $ignores", async ({ command }) => {
		const controller = new AbortController();
		await run(command, controller.signal);

		controller.abort();
		vi.advanceTimersByTime(5_000);

		await vi.waitFor(() => expect(isAlive(childPid), "child still runs").toBe(false));
	});

	it("end when the relay exits", async () => {
		const listeners = process.listeners("exit");
		await run("sleep 60 & echo $! >child; wait", new AbortController().signal);

		for (const onExit of process.listeners("exit")) {
			if (!listeners.includes(onExit)) onExit.call(process, 0);
		}

		await vi.waitFor(() => expect(isAlive(childPid), "child still runs").toBe(false));
	});
});

describe("restart recovery", () => {
	let tempDir: string;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-bg-restart-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		vi.resetModules();
		const { resetDatabase } = await import("../../src/storage/db.js");
		resetDatabase();
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) {
			delete process.env.TELCLAUDE_DATA_DIR;
		} else {
			process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
		}
	});

	it("marks in-flight jobs interrupted and leaves queued jobs pickable for the new runner", async () => {
		const {
			claimQueuedJobs,
			createJob,
			getJob,
			handleStartupInterruptions,
			startBackgroundRunner,
		} = await import("../../src/background/index.js");

		// Simulate a previous relay process that claimed but never completed.
		const stuck = createJob({
			title: "stuck",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: { kind: "noop" },
		});
		claimQueuedJobs();
		expect(getJob(stuck.id)?.status).toBe("running");

		// And a queued job that survived the crash.
		const pending = createJob({
			title: "pending",
			userId: "u",
			tier: "WRITE_LOCAL",
			payload: { kind: "noop", message: "recovered" },
		});

		// Restart path.
		const interrupted = await handleStartupInterruptions();
		expect(interrupted.map((j) => j.id)).toEqual([stuck.id]);
		expect(getJob(stuck.id)?.status).toBe("interrupted");

		const handle = startBackgroundRunner({ pollIntervalMs: 10 });
		await handle.tick();
		await settle(50);
		handle.stop();

		expect(getJob(pending.id)?.status).toBe("completed");
	});
});
