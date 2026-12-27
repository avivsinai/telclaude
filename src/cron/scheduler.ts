import { TURN_WAIT_LIMIT_MS } from "../hermes/turn-queue.js";
import { getChildLogger } from "../logging.js";
import {
	claimCronJobById,
	claimDueCronJobs,
	completeClaimedCronJob,
	HERMES_TURN_ACTIONS,
	listDueCronAlerts,
	releaseCronClaim,
	resetRunningCronJobs,
	settleCronAlert,
} from "./store.js";
import type { CronActionResult, CronJob } from "./types.js";

const logger = getChildLogger({ module: "cron-scheduler" });

export type CronScheduler = {
	stop: () => void;
};

/**
 * Cron executor receives an AbortSignal that fires on timeout.
 * Pass this signal down to HTTP requests so they actually get cancelled.
 */
export type CronExecutor = (job: CronJob, signal: AbortSignal) => Promise<CronActionResult>;

/**
 * Run a promise with a proper AbortController-based timeout.
 * Unlike the old Promise.race approach, this actually aborts the executor
 * when the timeout fires, freeing resources.
 */
/** Grace period after abort signal before we forcefully reject (10s). */
const ABORT_GRACE_MS = 10_000;
const ALERT_RETRY_MS = 10 * 60_000;
const ALERT_MAX_AGE_MS = 24 * 60 * 60_000;

async function runWithTimeout(
	executor: CronExecutor,
	job: CronJob,
	actionTimeoutMs: number,
): Promise<CronActionResult> {
	if (actionTimeoutMs <= 0) {
		return executor(job, new AbortController().signal);
	}
	// A turn has its own time limit, which starts after the queue.
	const timeoutMs = HERMES_TURN_ACTIONS.includes(job.action.kind)
		? actionTimeoutMs + TURN_WAIT_LIMIT_MS
		: actionTimeoutMs;

	const controller = new AbortController();

	// Hard-timeout fallback: even if executor ignores the signal, we reject
	// after timeoutMs + ABORT_GRACE_MS. This prevents stuck jobs from hanging forever.
	const executorPromise = executor(job, controller.signal);
	const hardDeadlineMs = timeoutMs + ABORT_GRACE_MS;

	let softTimer: ReturnType<typeof setTimeout> | undefined;
	let hardTimer: ReturnType<typeof setTimeout> | undefined;

	const hardTimeoutPromise = new Promise<never>((_resolve, reject) => {
		softTimer = setTimeout(() => {
			controller.abort(new Error(`cron job timed out after ${timeoutMs}ms`));
		}, timeoutMs);
		hardTimer = setTimeout(() => {
			reject(new Error(`cron job timed out after ${timeoutMs}ms (executor did not honor abort)`));
		}, hardDeadlineMs);

		if (typeof softTimer === "object" && "unref" in softTimer) softTimer.unref();
		if (typeof hardTimer === "object" && "unref" in hardTimer) hardTimer.unref();
	});

	try {
		return await Promise.race([executorPromise, hardTimeoutPromise]);
	} catch (err) {
		if (controller.signal.aborted && String(err).includes("timed out")) {
			throw new Error(`cron job timed out after ${timeoutMs}ms`);
		}
		throw err;
	} finally {
		if (softTimer) clearTimeout(softTimer);
		if (hardTimer) clearTimeout(hardTimer);
	}
}

async function executeClaimedJob(
	job: CronJob,
	executor: CronExecutor,
	timeoutMs: number,
): Promise<CronActionResult> {
	const startedAtMs = Date.now();
	try {
		const result = await runWithTimeout(executor, job, timeoutMs);
		if (result.runAtNextStart) {
			// Without this, the next start would take the claim for a run that was interrupted.
			releaseCronClaim(job.id);
			logger.info({ jobId: job.id }, "cron job left for the next relay start");
			return result;
		}
		completeClaimedCronJob({
			job,
			startedAtMs,
			status: result.ok ? "success" : "error",
			message: result.message,
			...(result.retryAtMs === undefined ? {} : { retryAtMs: result.retryAtMs }),
		});
		if (!result.ok) {
			logger.warn(
				{ jobId: job.id, message: result.message },
				"cron job finished with error status",
			);
		}
		return result;
	} catch (err) {
		const message = String(err);
		completeClaimedCronJob({
			job,
			startedAtMs,
			status: "error",
			message,
		});
		logger.error({ error: message, jobId: job.id }, "cron job execution failed");
		return {
			ok: false,
			message,
		};
	}
}

export async function runCronJobNow(params: {
	jobId: string;
	executor: CronExecutor;
	timeoutMs: number;
}): Promise<CronActionResult> {
	const claimed = claimCronJobById(params.jobId);
	if (!claimed) {
		return {
			ok: false,
			message: `job '${params.jobId}' not found or already running`,
		};
	}
	return await executeClaimedJob(claimed, params.executor, params.timeoutMs);
}

export function startCronScheduler(options: {
	pollIntervalMs: number;
	executor: CronExecutor;
	timeoutMs: number;
	/** Tells the owner about a failed or interrupted job. Must throw when nobody was told. */
	notifyFailure: (job: CronJob, reason: string) => Promise<void>;
	maxJobsPerTick?: number;
}): CronScheduler {
	const pollIntervalMs = Math.max(5_000, options.pollIntervalMs);
	const maxJobsPerTick = Math.max(1, options.maxJobsPerTick ?? 10);
	const createLane = (hermesTurns: boolean) => {
		let running = false;
		return async () => {
			if (running) {
				return;
			}
			running = true;
			try {
				// Claim one job at a time: after a restart, `running` must mean "was started".
				for (let count = 0; count < maxJobsPerTick; count += 1) {
					const [job] = claimDueCronJobs(Date.now(), 1, { hermesTurns });
					if (!job) break;
					const result = await executeClaimedJob(job, options.executor, options.timeoutMs);
					if (result.runAtNextStart) break;
				}
			} finally {
				running = false;
			}
		};
	};
	// A Hermes turn can wait long in the turn queue. Other jobs, such as reminders, do not wait
	// for it.
	const lanes = [createLane(true), createLane(false)];
	const tick = () => {
		for (const runLane of lanes) void runLane();
	};

	let alerting = false;
	const sendAlerts = async () => {
		if (alerting) {
			return;
		}
		alerting = true;
		try {
			for (const alert of listDueCronAlerts(Date.now())) {
				try {
					await options.notifyFailure(alert.job, alert.reason);
					settleCronAlert(alert, null);
				} catch (err) {
					const nowMs = Date.now();
					const giveUp = nowMs - alert.raisedAtMs >= ALERT_MAX_AGE_MS;
					logger.error(
						{ jobId: alert.job.id, error: String(err), giveUp },
						"cron failure alert was not delivered",
					);
					settleCronAlert(alert, giveUp ? null : nowMs + ALERT_RETRY_MS);
				}
			}
		} finally {
			alerting = false;
		}
	};

	const resetCount = resetRunningCronJobs();
	if (resetCount > 0) {
		logger.warn({ resetCount }, "reset stale running cron jobs on scheduler start");
	}

	const timer = setInterval(() => {
		tick();
		void sendAlerts();
	}, pollIntervalMs);
	timer.unref();

	tick();
	void sendAlerts();

	return {
		stop: () => {
			clearInterval(timer);
		},
	};
}
