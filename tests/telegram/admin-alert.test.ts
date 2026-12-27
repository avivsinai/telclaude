import { expect, it, vi } from "vitest";

const logger = vi.hoisted(() => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() }));
vi.mock("../../src/logging.js", () => ({ getChildLogger: () => logger }));
vi.mock("../../src/config/config.js", () => ({
	loadConfig: () => ({ telegram: { botToken: "123456:admin-alert-test" } }),
}));
vi.mock("../../src/storage/db.js", () => ({
	getDb: () => ({ prepare: () => ({ all: () => [] }) }),
}));

import { sendAdminAlert } from "../../src/telegram/admin-alert.js";

it("logs one error when no admin is linked, because callers ignore the rejection", async () => {
	const alert = { level: "error", title: "vault down", message: "m" } as const;

	await expect(sendAdminAlert(alert)).rejects.toThrow("No admin chats configured");
	await expect(sendAdminAlert(alert)).rejects.toThrow("No admin chats configured");

	expect(logger.error).toHaveBeenCalledTimes(1);
});
