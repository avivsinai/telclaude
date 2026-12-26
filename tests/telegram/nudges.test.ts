import fs from "node:fs";
import { afterEach, expect, it, vi } from "vitest";

const sendApprovalCard = vi.hoisted(() => vi.fn(async () => undefined));
vi.mock("../../src/telegram/cards/create-helpers.js", () => ({
	sendApprovalCard,
	sendAuthCard: vi.fn(),
	sendHeartbeatCard: vi.fn(),
	sendStatusCard: vi.fn(),
}));

const dataDir = vi.hoisted(() => {
	const dir = `${process.env.TMPDIR ?? "/tmp"}/telclaude-nudges-${process.pid}`;
	process.env.TELCLAUDE_DATA_DIR = dir;
	return dir;
});

import { TELCLAUDE_MCP_SIDE_EFFECT_HUMAN_APPROVAL_TOOL_KEY_PREFIX as prefix } from "../../src/hermes/mcp/side-effect-human-approval.js";
import { createApproval } from "../../src/security/approvals.js";
import { closeDb } from "../../src/storage/db.js";
import { createNudgeEngine } from "../../src/telegram/nudges.js";

afterEach(() => {
	closeDb();
	vi.useRealTimers();
	fs.rmSync(dataDir, { recursive: true, force: true });
});

it("reminds about a waiting message approval but not about a Hermes side effect", async () => {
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
	const { nonce } = createApproval({ ...row, chatId: 2, body: "use -----BEGIN PRIVATE KEY-----\nabc" });
	vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 3 * 60_000 });

	for (const chatId of [1, 2]) {
		await createNudgeEngine({
			api: {} as never,
			chatId,
			enabledKinds: ["approval_waiting"],
		}).tick();
	}

	expect(sendApprovalCard.mock.calls.map((call: unknown[]) => call[1])).toEqual([2]);
	// Its Approve button used up the approval and did not run the request.
	expect((sendApprovalCard.mock.calls[0] as unknown[])[2]).toMatchObject({
		notificationOnly: true,
		body: `use [REDACTED:ssh_private_key]\n\nApprove with /approve ${nonce}\nDeny with /deny ${nonce}`,
	});
});
