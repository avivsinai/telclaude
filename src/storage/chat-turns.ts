/**
 * Telegram turns that run now, so that the next start can report the turns that a restart
 * interrupted. A row holds no message text.
 */

import { getChildLogger } from "../logging.js";
import { getDb } from "./db.js";

const logger = getChildLogger({ module: "storage-chat-turns" });

export type InterruptedChatTurn = {
	chatId: number;
	messageId: string;
	/** The bot message that shows "Thinking..." or the unfinished answer, if there is one. */
	placeholderId: number | null;
};

/** A turn goes on without its row, so a failed write is only logged. */
function write(sql: string, ...params: Array<string | number>): void {
	try {
		getDb()
			.prepare(sql)
			.run(...params);
	} catch (err) {
		logger.warn({ error: String(err) }, "failed to record the state of a chat turn");
	}
}

export function startChatTurn(chatId: number, messageId: string): void {
	write(
		"INSERT OR REPLACE INTO chat_turns (chat_id, message_id, started_at) VALUES (?, ?, ?)",
		chatId,
		messageId,
		Date.now(),
	);
}

export function setChatTurnPlaceholder(
	chatId: number,
	messageId: string,
	placeholderId: number,
): void {
	write(
		"UPDATE chat_turns SET placeholder_id = ? WHERE chat_id = ? AND message_id = ?",
		placeholderId,
		chatId,
		messageId,
	);
}

/** The answer goes on in a new bot message; the old one is final. */
export function moveChatTurnPlaceholder(chatId: number, fromId: number, toId: number): void {
	write(
		"UPDATE chat_turns SET placeholder_id = ? WHERE chat_id = ? AND placeholder_id = ?",
		toId,
		chatId,
		fromId,
	);
}

export function endChatTurn(chatId: number, messageId: string): void {
	write("DELETE FROM chat_turns WHERE chat_id = ? AND message_id = ?", chatId, messageId);
}

/** Returns the turns that a previous process left, and deletes them: each is reported once. */
export function takeInterruptedChatTurns(): InterruptedChatTurn[] {
	return getDb()
		.prepare(
			`DELETE FROM chat_turns
			 RETURNING chat_id AS chatId, message_id AS messageId, placeholder_id AS placeholderId`,
		)
		.all() as InterruptedChatTurn[];
}
