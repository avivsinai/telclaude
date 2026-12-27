import type { TelclaudeConfig } from "../config/config.js";
import { redactSecrets } from "../security/output-filter.js";
import { sendAdminAlert } from "../telegram/admin-alert.js";
import { sendTelegramMessage } from "../telegram/outbound.js";
import { resolveCronDeliveryDestination } from "./agent-action.js";
import type { CronJob } from "./types.js";

const MAX_REASON_CHARS = 300;

/**
 * Tell the owner that a scheduled job failed or was interrupted. A prompt job
 * reports to its own chat. Every other job, and a prompt job whose chat cannot
 * be reached, reports to the admins. Throws when nobody could be told.
 */
export async function sendCronFailureAlert(
	job: CronJob,
	reason: string,
	cfg: TelclaudeConfig,
): Promise<void> {
	const shownReason = redactSecrets(reason).slice(0, MAX_REASON_CHARS);
	const next =
		job.enabled && job.nextRunAtMs !== null
			? `Next run: ${new Date(job.nextRunAtMs).toISOString()}.`
			: "It will not run again. Create it again if you still need it.";
	let message = `Scheduled task "${redactSecrets(job.name)}" (${job.id}) failed: ${shownReason}. ${next}`;

	const destination =
		job.action.kind === "agent-prompt" ? resolveCronDeliveryDestination(job) : null;
	const token = cfg.telegram?.botToken ?? process.env.TELEGRAM_BOT_TOKEN;
	if (destination && token) {
		const sent = await sendTelegramMessage({
			token,
			chatId: destination.chatId,
			text: message,
			messageThreadId: destination.threadId,
			secretFilterConfig: cfg.security?.secretFilter,
		});
		if (sent.success) return;
		// SECURITY: The admin alert has no secret filter of its own.
		if (sent.blocked) {
			message = `Scheduled task ${job.id} failed. The secret filter blocked the details. ${next}`;
		}
	}
	await sendAdminAlert({ level: "error", title: "Scheduled task failed", message });
}
