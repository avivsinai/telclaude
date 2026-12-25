import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const sendApprovalCard = vi.hoisted(() => vi.fn(async () => undefined));
vi.mock("../../src/telegram/cards/create-helpers.js", () => ({
	sendApprovalCard,
	sendAuthCard: vi.fn(),
	sendHeartbeatCard: vi.fn(),
	sendStatusCard: vi.fn(),
}));

let tempDir: string;

beforeEach(() => {
	tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-nudges-"));
	vi.stubEnv("TELCLAUDE_DATA_DIR", tempDir);
	vi.resetModules();
	vi.useFakeTimers({ toFake: ["Date"] });
});

afterEach(async () => {
	const { closeDb } = await import("../../src/storage/db.js");
	closeDb();
	vi.useRealTimers();
	vi.unstubAllEnvs();
	fs.rmSync(tempDir, { recursive: true, force: true });
});

it("reminds about a waiting message approval but not about a Hermes side effect", async () => {
	const { createApproval } = await import("../../src/security/approvals.js");
	const { TELCLAUDE_MCP_SIDE_EFFECT_HUMAN_APPROVAL_TOOL_KEY_PREFIX: prefix } = await import(
		"../../src/hermes/mcp/side-effect-human-approval.js"
	);
	const { createNudgeEngine } = await import("../../src/telegram/nudges.js");
	const row = {
		requestId: "r",
		tier: "WRITE_LOCAL",
		from: "u",
		to: "bot",
		messageId: "1",
		observerClassification: "WARN",
		observerConfidence: 1,
	} as const;
	createApproval({ ...row, chatId: 1, body: "send the mail", toolKey: `${prefix}:digest` });
	createApproval({ ...row, chatId: 2, body: "run the build" });
	vi.setSystemTime(Date.now() + 3 * 60_000);

	for (const chatId of [1, 2]) {
		await createNudgeEngine({
			api: {} as never,
			chatId,
			enabledKinds: ["approval_waiting"],
		}).tick();
	}

	expect(sendApprovalCard.mock.calls.map((call: unknown[]) => call[1])).toEqual([2]);
});
