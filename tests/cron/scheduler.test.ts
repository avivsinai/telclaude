import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CronActionResult, CronAddInput, CronJob } from "../../src/cron/types.js";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;
const NOW_MS = Date.parse("2026-02-21T10:00:00.000Z");
const DUE_MS = NOW_MS + 60_000;
const POLL_MS = 15_000;

describe("cron scheduler", () => {
	let tempDir: string;
	let stop: (() => void) | undefined;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-cron-scheduler-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		vi.resetModules();
		vi.useFakeTimers({ now: NOW_MS });
		const { resetDatabase } = await import("../../src/storage/db.js");
		resetDatabase();
	});

	afterEach(() => {
		stop?.();
		stop = undefined;
		vi.useRealTimers();
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) delete process.env.TELCLAUDE_DATA_DIR;
		else process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
	});

	function oneShot(id: string): CronAddInput {
		return {
			id,
			name: id,
			schedule: { kind: "at", at: new Date(DUE_MS).toISOString() },
			action: { kind: "agent-prompt", prompt: "book the table" },
			deliveryTarget: { kind: "chat", chatId: 123 },
		};
	}

	async function start(
		executor: (job: CronJob, signal: AbortSignal) => Promise<CronActionResult>,
		notifyFailure: (job: CronJob, reason: string) => Promise<void> = async () => {},
		pollIntervalMs = POLL_MS,
	) {
		const { startCronScheduler } = await import("../../src/cron/scheduler.js");
		stop = startCronScheduler({
			pollIntervalMs,
			timeoutMs: 0,
			executor,
			notifyFailure,
		}).stop;
		await vi.advanceTimersByTimeAsync(0);
	}

	it("keeps the scheduled run of a one-shot job after an early manual run", async () => {
		const { addCronJob, getCronJob } = await import("../../src/cron/store.js");
		const { runCronJobNow } = await import("../../src/cron/scheduler.js");
		addCronJob(oneShot("early"), NOW_MS);

		await runCronJobNow({
			jobId: "early",
			timeoutMs: 0,
			executor: async () => ({ ok: true, message: "sent" }),
		});

		expect(getCronJob("early")).toMatchObject({
			enabled: true,
			running: false,
			nextRunAtMs: DUE_MS,
			lastStatus: "success",
		});
	});

	it.each([
		["one-shot", oneShot("job"), { enabled: false, nextRunAtMs: null }],
		[
			"recurring",
			{ ...oneShot("job"), schedule: { kind: "every", everyMs: 60_000 } } as CronAddInput,
			{ enabled: true, nextRunAtMs: DUE_MS + 1_000 + 60_000 },
		],
	])("does not repeat a %s prompt that a relay restart interrupted", async (_kind, input, next) => {
		const { addCronJob, claimDueCronJobs, getCronJob, listCronRuns } = await import(
			"../../src/cron/store.js"
		);
		addCronJob(input, NOW_MS);
		expect(claimDueCronJobs(DUE_MS)).toHaveLength(1);
		vi.setSystemTime(DUE_MS + 1_000);
		const executor = vi.fn(async () => ({ ok: true, message: "sent" }));
		const notifyFailure = vi.fn(async () => {});

		await start(executor, notifyFailure);

		expect(executor).not.toHaveBeenCalled();
		expect(getCronJob("job")).toMatchObject({
			...next,
			running: false,
			lastStatus: "error",
			lastError: expect.stringContaining("result is unknown"),
		});
		expect(listCronRuns("job")).toMatchObject([{ startedAtMs: DUE_MS, status: "error" }]);
		expect(notifyFailure).toHaveBeenCalledOnce();
	});

	it("starts a one-shot prompt again only when the runtime was never reached", async () => {
		const { addCronJob, getCronJob } = await import("../../src/cron/store.js");
		const { runCronJobNow } = await import("../../src/cron/scheduler.js");
		const { executeScheduledAgentPromptAction } = await import("../../src/cron/agent-action.js");
		const { HermesApiRuntimeAdapter } = await import("../../src/hermes/api-adapter.js");
		const { setHermesPrivateRuntimeAdapterForTest } = await import(
			"../../src/hermes/private-execute.js"
		);
		const runWithFetchError = async (jobId: string, cause: { code: string; syscall: string }) => {
			setHermesPrivateRuntimeAdapterForTest(
				new HermesApiRuntimeAdapter({
					baseUrl: "http://127.0.0.1:8642",
					apiKey: "test",
					fetch: async () => {
						throw new TypeError("fetch failed", {
							cause: Object.assign(new Error(cause.code), cause),
						});
					},
				}),
			);
			await runCronJobNow({
				jobId,
				timeoutMs: 0,
				executor: (job, signal) =>
					executeScheduledAgentPromptAction(
						job,
						{
							telegram: { botToken: "test" },
							cron: { timeoutSeconds: 30 },
							security: {},
						} as never,
						signal,
					),
			});
			return getCronJob(jobId);
		};
		addCronJob(oneShot("unreachable"), NOW_MS);
		addCronJob(oneShot("cut-off"), NOW_MS);
		vi.setSystemTime(DUE_MS);

		const refused = { code: "ECONNREFUSED", syscall: "connect" };
		const first = await runWithFetchError("unreachable", refused);
		expect(first).toMatchObject({ enabled: true, nextRunAtMs: DUE_MS + 60_000 });
		vi.setSystemTime(DUE_MS + 60_000);
		const second = await runWithFetchError("unreachable", refused);
		expect(second).toMatchObject({ enabled: true, nextRunAtMs: DUE_MS + 6 * 60_000 });
		vi.setSystemTime(DUE_MS + 6 * 60_000);
		const third = await runWithFetchError("unreachable", refused);
		expect(third).toMatchObject({ enabled: false, nextRunAtMs: null, lastStatus: "error" });

		const cutOff = await runWithFetchError("cut-off", { code: "ECONNRESET", syscall: "read" });
		expect(cutOff).toMatchObject({ enabled: false, nextRunAtMs: null, lastStatus: "error" });
	});

	it("marks only the job that really runs as running", async () => {
		const { addCronJob, getCronJob } = await import("../../src/cron/store.js");
		addCronJob(oneShot("first"), NOW_MS);
		addCronJob(oneShot("second"), NOW_MS);
		vi.setSystemTime(DUE_MS);
		const started: string[] = [];

		await start((job) => {
			started.push(job.id);
			return new Promise(() => {});
		});

		expect(started).toHaveLength(1);
		const waiting = started[0] === "first" ? "second" : "first";
		expect(getCronJob(waiting)).toMatchObject({ enabled: true, running: false });
	});

	it("runs other due jobs while a scheduled prompt waits for its turn", async () => {
		const { addCronJob } = await import("../../src/cron/store.js");
		addCronJob(oneShot("prompt"), NOW_MS);
		addCronJob({ ...oneShot("scan"), action: { kind: "curator-scan" } }, NOW_MS);
		vi.setSystemTime(DUE_MS);
		const started: string[] = [];

		await start((job) => {
			started.push(job.id);
			return job.id === "scan" ? Promise.resolve({ ok: true, message: "" }) : new Promise(() => {});
		});

		expect(started.sort()).toEqual(["prompt", "scan"]);
	});

	describe("with a chat turn in the Hermes container", () => {
		/** Starts the scheduler with one due prompt behind a chat turn that never ends. */
		async function startBehindChatTurn() {
			const { addCronJob } = await import("../../src/cron/store.js");
			const { executeScheduledAgentPromptAction } = await import("../../src/cron/agent-action.js");
			const {
				setHermesPrivateRuntimeAdapterForTest,
				setHermesPrivateRuntimeMcpAuthorityActivation,
			} = await import("../../src/hermes/private-execute.js");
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
			addCronJob(oneShot("once"), NOW_MS);
			vi.setSystemTime(DUE_MS);
			await hermesTurnQueue.enter("runtime:private", { waitLimitMs: 0 });
			const sendMessage = vi.fn(async () => ({ success: true, messageId: 1 }));
			const notifyFailure = vi.fn(async () => {});
			const cfg = { telegram: { botToken: "token" }, cron: { timeoutSeconds: 900 }, security: {} };
			await start(
				(job, signal) =>
					executeScheduledAgentPromptAction(job, cfg as never, signal, { sendMessage }),
				notifyFailure,
			);
			return { hermesTurnQueue, sendMessage, notifyFailure };
		}

		it("runs the prompt at the next start when the relay shuts down before its turn", async () => {
			const { hermesTurnQueue, sendMessage, notifyFailure } = await startBehindChatTurn();
			hermesTurnQueue.close();
			stop?.();
			await vi.advanceTimersByTimeAsync(0);

			const executor = vi.fn(async () => ({ ok: true, message: "sent" }));
			await start(executor, notifyFailure);

			expect(executor).toHaveBeenCalledOnce();
			expect(notifyFailure).not.toHaveBeenCalled();
			expect(sendMessage).not.toHaveBeenCalled();
		});

		it("reports a one-shot prompt that waited too long once", async () => {
			const { sendMessage, notifyFailure } = await startBehindChatTurn();

			await vi.advanceTimersByTimeAsync(20 * 60_000);

			expect(notifyFailure).toHaveBeenCalledOnce();
			expect(notifyFailure).toHaveBeenCalledWith(
				expect.objectContaining({ id: "once", enabled: false }),
				expect.stringContaining("busy with another task"),
			);
			expect(sendMessage).not.toHaveBeenCalled();
		});
	});

	it("reports a failed one-shot job again until the alert is delivered", async () => {
		const { addCronJob } = await import("../../src/cron/store.js");
		addCronJob(oneShot("failing"), NOW_MS);
		vi.setSystemTime(DUE_MS);
		const notifyFailure = vi
			.fn<(job: CronJob, reason: string) => Promise<void>>()
			.mockRejectedValueOnce(new Error("Telegram is down"))
			.mockResolvedValue(undefined);

		await start(async () => ({ ok: false, message: "model refused" }), notifyFailure);
		await vi.advanceTimersByTimeAsync(60 * 60_000);

		expect(notifyFailure).toHaveBeenCalledTimes(2);
		expect(notifyFailure).toHaveBeenLastCalledWith(
			expect.objectContaining({ id: "failing", lastError: "model refused", nextRunAtMs: null }),
			"model refused",
		);
	});

	it("keeps the alert of an interrupted run through later runs, for 24 hours", async () => {
		const { addCronJob, claimDueCronJobs, getCronJob } = await import("../../src/cron/store.js");
		addCronJob({ ...oneShot("job"), schedule: { kind: "every", everyMs: 3 * 60_000 } }, NOW_MS);
		expect(claimDueCronJobs(NOW_MS + 3 * 60_000)).toHaveLength(1);
		vi.setSystemTime(NOW_MS + 3 * 60_000);
		const notifyFailure = vi.fn(async () => {
			throw new Error("Telegram is down");
		});

		await start(async () => ({ ok: true, message: "sent" }), notifyFailure, 2 * 60_000);
		await vi.advanceTimersByTimeAsync(10 * 60_000);
		expect(getCronJob("job")).toMatchObject({ lastStatus: "success", lastError: null });
		expect(notifyFailure).toHaveBeenNthCalledWith(
			2,
			expect.objectContaining({ id: "job" }),
			expect.stringContaining("result is unknown"),
		);

		await vi.advanceTimersByTimeAsync(24 * 60 * 60_000);
		const attempts = notifyFailure.mock.calls.length;
		await vi.advanceTimersByTimeAsync(60 * 60_000);
		expect(notifyFailure).toHaveBeenCalledTimes(attempts);
		// The first attempt, then one every 10 minutes up to hour 24.
		expect(attempts).toBe(1 + 24 * 6);
	});
});
