import { beforeEach, describe, expect, it, vi } from "vitest";
import type { TelclaudeConfig } from "../../src/config/config.js";
import type { CronJob } from "../../src/cron/types.js";

const sendTelegramMessage = vi.hoisted(() => vi.fn());
const sendAdminAlert = vi.hoisted(() => vi.fn());
vi.mock("../../src/telegram/outbound.js", () => ({ sendTelegramMessage }));
vi.mock("../../src/telegram/admin-alert.js", () => ({ sendAdminAlert }));

const { sendCronFailureAlert } = await import("../../src/cron/failure-alert.js");

const CONFIG = { telegram: { botToken: "test" }, security: {} } as TelclaudeConfig;
const JOB: CronJob = {
	id: "cron-1",
	name: "book the table",
	enabled: false,
	running: false,
	ownerId: null,
	deliveryTarget: { kind: "chat", chatId: 123, threadId: 9 },
	schedule: { kind: "at", at: "2026-02-21T10:00:00.000Z" },
	action: { kind: "agent-prompt", prompt: "book the table" },
	nextRunAtMs: null,
	lastRunAtMs: 1,
	lastStatus: "success",
	lastError: null,
	createdAtMs: 0,
	updatedAtMs: 1,
};

describe("cron failure alert", () => {
	beforeEach(() => vi.resetAllMocks());

	it("tells the chat of the job, and the admins when that chat cannot be reached", async () => {
		sendTelegramMessage.mockResolvedValueOnce({ success: true });
		await sendCronFailureAlert(JOB, "the result is unknown", CONFIG);
		expect(sendTelegramMessage).toHaveBeenCalledWith(
			expect.objectContaining({
				chatId: 123,
				messageThreadId: 9,
				text: expect.stringMatching(/book the table.*result is unknown.*will not run again/s),
			}),
		);
		expect(sendAdminAlert).not.toHaveBeenCalled();

		sendTelegramMessage.mockResolvedValueOnce({ success: false, error: "chat not found" });
		await sendCronFailureAlert(JOB, "the result is unknown", CONFIG);
		expect(sendAdminAlert).toHaveBeenCalledWith(
			expect.objectContaining({ message: expect.stringContaining("book the table") }),
		);
	});

	it("does not send text that the secret filter blocked to the admins", async () => {
		sendTelegramMessage.mockResolvedValueOnce({ success: false, blocked: true, error: "blocked" });
		await sendCronFailureAlert(JOB, "bad key custom-secret", CONFIG);

		const alert = sendAdminAlert.mock.lastCall?.[0];
		expect(alert.message).toContain("cron-1");
		expect(alert.message).not.toContain("custom-secret");
	});
});
