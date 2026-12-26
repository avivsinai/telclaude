import { getChildLogger } from "../../../logging.js";
import { consumeApproval, denyApproval } from "../../../security/approvals.js";
import { redactSecrets } from "../../../security/output-filter.js";
import type {
	ApprovalCardAction,
	ApprovalCardState,
	CardExecutionContext,
	CardExecutionResult,
	CardInstance,
	CardKind,
	CardRenderer,
	CardRenderResult,
} from "../types.js";
import { btn, esc, keyboard, renderTerminalState } from "./helpers.js";

const logger = getChildLogger({ module: "approval-card" });

type K = typeof CardKind.Approval;

function sanitizeCardState(state: ApprovalCardState): ApprovalCardState {
	return {
		...state,
		title: redactSecrets(state.title),
		body: redactSecrets(state.body),
		...(state.explanation ? { explanation: redactSecrets(state.explanation) } : {}),
	};
}

/**
 * Telegram sends only the bare command when the user taps `/deny <code>` in plain text, and a bare
 * `/deny` denies the newest request. As code, a tap copies the whole command.
 */
function commandsAsCode(escapedBody: string): string {
	return escapedBody.replace(/^(Approve|Deny) with (\/(?:approve|deny) \w+)$/gm, "$1 with `$2`");
}

export const approvalRenderer: CardRenderer<K> = {
	render(card: CardInstance<K>): CardRenderResult {
		const s = sanitizeCardState(card.state);
		const safeCard = { ...card, state: s };

		const terminal = renderTerminalState(safeCard, s.title);
		if (terminal) {
			// Add outcome detail for consumed approvals
			if (card.status === "consumed") {
				const outcome = s.approved ? "\u2705 Approved" : s.denied ? "\u274C Denied" : "Processed";
				return {
					text: `\uD83D\uDD10 *${esc(s.title)}*\n\n${esc(s.body)}\n\n_${esc(outcome)}_`,
					parseMode: "MarkdownV2",
					keyboard: null,
				};
			}
			return terminal;
		}

		const body = s.notificationOnly ? commandsAsCode(esc(s.body)) : esc(s.body);
		let text = `\uD83D\uDD10 *${esc(s.title)}*\n\n${body}`;

		if (s.explanation) {
			text += `\n\n\uD83D\uDCA1 _${esc(s.explanation)}_`;
		}
		if (s.notificationOnly) {
			return { text, parseMode: "MarkdownV2", keyboard: null };
		}

		const kb = keyboard()
			.text("\u2705 Approve", btn(card, "approve"))
			.text("\u274C Deny", btn(card, "deny"))
			.row()
			.text("\uD83D\uDCA1 Explain", btn(card, "explain"));

		return { text, parseMode: "MarkdownV2", keyboard: kb };
	},

	reduce(card: CardInstance<K>, action: ApprovalCardAction): ApprovalCardState {
		const s = { ...card.state };
		switch (action.type) {
			case "approve":
				return { ...s, approved: true, denied: false };
			case "deny":
				return { ...s, denied: true, approved: false };
			case "explain":
				return { ...s, explanation: s.explanation ?? "Pending explanation..." };
			case "refresh":
				return s;
		}
	},

	async execute(context: CardExecutionContext<K>): Promise<CardExecutionResult<K>> {
		const { action, card } = context;
		if (card.state.notificationOnly) {
			return {
				state: card.state,
				callbackText: "Use the /approve command shown on the card.",
				callbackAlert: true,
				rerender: false,
			};
		}

		switch (action.type) {
			case "approve": {
				// entityRef is stored as "approval:<nonce>" — strip the prefix for the DB lookup
				const nonce = card.entityRef.replace(/^approval:/, "");
				const result = consumeApproval(nonce, card.chatId);
				if (!result.success) {
					logger.warn({ nonce, error: result.error }, "approval card: consumeApproval failed");
					return {
						callbackText: `Approval failed: ${result.error}`,
						callbackAlert: true,
					};
				}
				return {
					state: { ...card.state, approved: true, denied: false },
					status: "consumed",
					callbackText: "Approved",
				};
			}

			case "deny": {
				// entityRef is stored as "approval:<nonce>" — strip the prefix for the DB lookup
				const nonce = card.entityRef.replace(/^approval:/, "");
				const result = denyApproval(nonce, card.chatId);
				if (!result.success) {
					logger.warn({ nonce, error: result.error }, "approval card: denyApproval failed");
					return {
						callbackText: `Denial failed: ${result.error}`,
						callbackAlert: true,
					};
				}
				return {
					state: { ...card.state, denied: true, approved: false },
					status: "consumed",
					callbackText: "Denied",
				};
			}

			case "explain": {
				const safeState = sanitizeCardState(card.state);
				await context.ctx.api.sendMessage(card.chatId, safeState.body, {
					message_thread_id: card.threadId,
				});
				return {
					state: { ...safeState, explanation: safeState.body },
					callbackText: "Explanation sent",
					rerender: true,
				};
			}

			case "refresh":
				return { rerender: true };
		}
	},
};
