import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CronActionResult } from "../../src/cron/types.js";

describe("cron scheduler", () => {
	let tempDir: string;
	let stop: () => void;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-cron-scheduler-"));
		vi.stubEnv("TELCLAUDE_DATA_DIR", tempDir);
		vi.resetModules();
		const { resetDatabase } = await import("../../src/storage/db.js");
		resetDatabase();
	});

	afterEach(() => {
		stop();
		vi.unstubAllEnvs();
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	it("runs other due jobs while a scheduled prompt waits for its turn", async () => {
		const { addCronJob } = await import("../../src/cron/store.js");
		const { startCronScheduler } = await import("../../src/cron/scheduler.js");
		const dueAtMs = Date.now() - 60_000;
		const schedule = { kind: "at", at: new Date(dueAtMs).toISOString() } as const;
		addCronJob({ name: "p", schedule, action: { kind: "agent-prompt", prompt: "p" } }, dueAtMs - 1);
		addCronJob({ name: "scan", schedule, action: { kind: "curator-scan" } }, dueAtMs - 1);
		const started: string[] = [];
		let finishPrompt: (result: CronActionResult) => void = () => {};

		({ stop } = startCronScheduler({
			pollIntervalMs: 15_000,
			timeoutMs: 0,
			executor: (job) => {
				started.push(job.name);
				return job.name === "scan"
					? Promise.resolve({ ok: true, message: "" })
					: new Promise((resolve) => {
							finishPrompt = resolve;
						});
			},
		}));
		await settle();

		expect(started.sort()).toEqual(["p", "scan"]);
		finishPrompt({ ok: true, message: "" });
		await settle();
	});

	it("runs a scheduled prompt at the next start when the relay shuts down before its turn", async () => {
		const { executeScheduledAgentPromptAction } = await import("../../src/cron/agent-action.js");
		const { startCronScheduler } = await import("../../src/cron/scheduler.js");
		const { addCronJob, claimDueCronJobs, resetRunningCronJobs } = await import(
			"../../src/cron/store.js"
		);
		const { setHermesPrivateRuntimeAdapterForTest, setHermesPrivateRuntimeMcpAuthorityActivation } =
			await import("../../src/hermes/private-execute.js");
		const { hermesTurnQueue } = await import("../../src/hermes/turn-queue.js");
		setHermesPrivateRuntimeMcpAuthorityActivation({
			activate: ({ authorityHandle }) => ({ id: authorityHandle, expiresAtMs: 0 }),
			revoke: () => true,
		});
		setHermesPrivateRuntimeAdapterForTest({
			run: async function* () {
				yield { type: "done", response: "scheduled answer" };
			},
		});
		const dueAtMs = Date.now() - 60_000;
		const job = addCronJob(
			{
				name: "once",
				schedule: { kind: "at", at: new Date(dueAtMs).toISOString() },
				deliveryTarget: { kind: "chat", chatId: 123 },
				action: { kind: "agent-prompt", prompt: "scheduled" },
			},
			dueAtMs - 1,
		);
		const sendMessage = vi.fn(async () => ({ success: true, messageId: 1 }));
		const cfg = { telegram: { botToken: "token" }, cron: { timeoutSeconds: 900 }, security: {} };
		let run: Promise<CronActionResult> | undefined;

		await hermesTurnQueue.enter("runtime:private", { waitLimitMs: 0 }); // a chat turn runs
		({ stop } = startCronScheduler({
			pollIntervalMs: 15_000,
			timeoutMs: 900_000,
			executor: (claimed, signal) => {
				run = executeScheduledAgentPromptAction(claimed, cfg as never, signal, { sendMessage });
				return run;
			},
		}));
		await settle();
		hermesTurnQueue.close();
		expect(await run).toMatchObject({ ok: false });
		await settle();

		resetRunningCronJobs(); // the first step of the next start
		expect(claimDueCronJobs().map((claimed) => claimed.id)).toEqual([job.id]);
		expect(sendMessage).not.toHaveBeenCalled();
	});
});

function settle(): Promise<void> {
	return new Promise((resolve) => setImmediate(resolve));
}
