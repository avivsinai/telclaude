import { getChildLogger } from "../../logging.js";
import {
	denyApproval,
	type PendingApproval,
	peekPendingApprovalByNonce,
} from "../../security/approvals.js";
import { redactSecrets } from "../../security/output-filter.js";
import type { StepUpVerificationMetadata } from "../../security/totp-session.js";
import type { TelclaudeMcpProviderWriteExecuteResult } from "./ledger-execute.js";
import {
	type SideEffectHumanApprovalController,
	TELCLAUDE_MCP_SIDE_EFFECT_HUMAN_APPROVAL_TOOL_KEY_PREFIX,
} from "./side-effect-human-approval.js";
import type {
	TelclaudeMcpSideEffectLedger,
	TelclaudeMcpSideEffectRecord,
} from "./side-effect-ledger.js";

export type TelclaudeLiveMcpSideEffectApprovalBinding = {
	readonly ledger: TelclaudeMcpSideEffectLedger;
	readonly controller: SideEffectHumanApprovalController;
	/** Runs an approved provider write at once. Without it the agent must execute the write. */
	readonly executeApprovedProviderWrite?: (
		actionRef: string,
	) => Promise<TelclaudeMcpProviderWriteExecuteResult>;
};

export type TelclaudeLiveMcpSideEffectApprovalPublisher = (input: {
	readonly chatId: number;
	readonly nonce: string;
	readonly domain: string;
	readonly service: string;
	readonly action: string;
}) => void | Promise<void>;

export type TelclaudeLiveMcpSideEffectApprovalConsumeInput = {
	readonly nonce: string;
	readonly chatId: number;
	readonly stepUp?: StepUpVerificationMetadata;
};

export type TelclaudeLiveMcpSideEffectApprovalExecution = {
	readonly outcome: "done" | "running" | "unknown" | "refused";
	readonly message: string;
};

export type TelclaudeLiveMcpSideEffectApprovalConsumeResult =
	| {
			readonly handled: true;
			readonly ok: true;
			readonly actionRef: string;
			readonly approvalId: string;
			readonly execution?: TelclaudeLiveMcpSideEffectApprovalExecution;
	  }
	| {
			readonly handled: true;
			readonly ok: false;
			readonly reason: string;
	  }
	| { readonly handled: false };

const PROVIDER_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

const logger = getChildLogger({ module: "hermes-live-mcp-approvals" });

let activeBinding: TelclaudeLiveMcpSideEffectApprovalBinding | null = null;

export function setTelclaudeLiveMcpSideEffectApprovalBinding(
	binding: TelclaudeLiveMcpSideEffectApprovalBinding | null,
): void {
	activeBinding = binding;
}

export function requestTelclaudeLiveMcpSideEffectApproval(
	controller: SideEffectHumanApprovalController,
	record: TelclaudeMcpSideEffectRecord,
	publish?: TelclaudeLiveMcpSideEffectApprovalPublisher,
): Promise<void> {
	if (record.kind === "scheduled-outbound") {
		throw new Error("scheduled outbound cannot enter the live human approval lane");
	}
	const chatId = chatIdFromTelegramActor(record.approverActorId);
	if (chatId === null) {
		throw new Error("live MCP side-effect approverActorId must be formatted as telegram:<chat-id>");
	}
	return controller.request({ record, chatId }).then(async (requested) => {
		if (!requested.ok) {
			throw new Error(requested.reason);
		}
		if (publish && requested.autoGranted !== true) {
			try {
				await publish({
					chatId,
					nonce: requested.nonce,
					domain: record.domain,
					...approvalNotificationFields(record),
				});
			} catch {
				denyApproval(requested.nonce, chatId);
				throw new Error("side-effect approval notification failed");
			}
		}
	});
}

export async function consumeTelclaudeLiveMcpSideEffectApproval(
	input: TelclaudeLiveMcpSideEffectApprovalConsumeInput,
): Promise<TelclaudeLiveMcpSideEffectApprovalConsumeResult> {
	const approvalNonce = input.nonce.trim().toLowerCase();
	const pending = peekPendingApprovalByNonce(approvalNonce);
	if (!pending.success) return { handled: false };
	if (!isTelclaudeLiveMcpSideEffectApproval(pending.data)) {
		return { handled: false };
	}
	if (pending.data.chatId !== input.chatId) {
		return {
			handled: true,
			ok: false,
			reason: "This approval code belongs to a different chat.",
		};
	}
	if (!activeBinding) {
		return {
			handled: true,
			ok: false,
			reason: "Hermes side-effect approval runtime is unavailable; re-request approval.",
		};
	}
	const actionRef = pending.data.sessionKey ?? pending.data.messageId;
	const record = activeBinding.ledger.get(actionRef);
	if (!record) {
		return {
			handled: true,
			ok: false,
			reason: "Hermes side-effect approval record is unavailable; re-request approval.",
		};
	}
	// The Telegram /approve handler derives this only from trusted TOTP session
	// state. If the proof is absent or stale, the controller leaves the pending
	// approval intact and fails closed before minting side-effect tokens.
	const consumed = await activeBinding.controller.consume({
		record,
		chatId: input.chatId,
		approverActorId: telegramActorForChat(input.chatId),
		approvalNonce,
		stepUp: input.stepUp,
	});
	if (!consumed.ok) {
		return { handled: true, ok: false, reason: consumed.reason };
	}
	const approved = {
		handled: true,
		ok: true,
		actionRef: consumed.actionRef,
		approvalId: consumed.approvalId,
	} as const;
	const { ledger, executeApprovedProviderWrite } = activeBinding;
	// Without a turn there is no live authority to check, so only the agent can execute.
	if (record.kind !== "provider" || !record.turnConversationRef || !executeApprovedProviderWrite) {
		return approved;
	}
	const result = await executeApprovedProviderWrite(actionRef).catch((error: unknown) => ({
		ok: false as const,
		code: "relay_execution_failed",
		reason: redactSecrets(error instanceof Error ? error.message : String(error)),
		retryable: false,
	}));
	const execution = approvalExecution(result, ledger.get(actionRef));
	// The reply asks for a new prepare, so the agent must not run this one with the same approval.
	if (execution.outcome === "refused") ledger.revoke(actionRef, "relay execution refused");
	logger.info(
		{
			actionRef,
			approvalId: consumed.approvalId,
			outcome: execution.outcome,
			...(result.ok ? {} : { code: result.code, reason: result.reason }),
		},
		"relay executed an approved provider write",
	);
	return { ...approved, execution };
}

const AGENT_EXECUTED_FIRST_CODES = new Set([
	"approval_replayed",
	"approval_token_unavailable",
	"effect_execution_in_flight",
]);

/** The agent can win the race for the same write, so the outcome comes from the ledger record. */
function approvalExecution(
	result: TelclaudeMcpProviderWriteExecuteResult,
	record: TelclaudeMcpSideEffectRecord | null,
): TelclaudeLiveMcpSideEffectApprovalExecution {
	if (result.ok || record?.status === "executed") {
		return { outcome: "done", message: "Approved. The action is done." };
	}
	if (record?.status !== "failed" && AGENT_EXECUTED_FIRST_CODES.has(result.code)) {
		return {
			outcome: "running",
			message: "Approved. The agent used this approval first; its result is not known yet.",
		};
	}
	if (
		record?.status === "executing" ||
		(record?.status === "failed" && record.failReason?.startsWith("provider_result_unknown"))
	) {
		return {
			outcome: "unknown",
			message:
				"Approved, but the result is not known: the provider may have done the action. Check it there before you ask for it again.",
		};
	}
	return {
		outcome: "refused",
		message: `Approved, but the action did not run (${result.code}). Ask the agent to prepare it again.`,
	};
}

/** The notification leaves the relay, so it never carries targets, bodies, params or accounts. */
function approvalNotificationFields(
	record: Exclude<TelclaudeMcpSideEffectRecord, { kind: "scheduled-outbound" }>,
): { service: string; action: string } {
	switch (record.kind) {
		case "provider":
			// The runtime chooses these strings; free text here could carry content or forge card lines.
			if (!PROVIDER_IDENTIFIER.test(record.service) || !PROVIDER_IDENTIFIER.test(record.action)) {
				throw new Error("provider service and action must be plain identifiers");
			}
			return { service: record.service, action: record.action };
		case "browser-write":
			return { service: "browser", action: record.actionVerb };
		case "outbound":
			return { service: "outbound", action: record.channel };
	}
}

function isTelclaudeLiveMcpSideEffectApproval(approval: PendingApproval): boolean {
	return (
		approval.toolKey?.startsWith(`${TELCLAUDE_MCP_SIDE_EFFECT_HUMAN_APPROVAL_TOOL_KEY_PREFIX}:`) ??
		false
	);
}

function telegramActorForChat(chatId: number): string {
	return `telegram:${chatId}`;
}

function chatIdFromTelegramActor(actorId: string): number | null {
	const match = /^telegram:(-?\d+)$/.exec(actorId.trim());
	if (!match?.[1]) return null;
	const chatId = Number.parseInt(match[1], 10);
	return Number.isSafeInteger(chatId) ? chatId : null;
}
