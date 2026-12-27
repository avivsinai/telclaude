import { autoRetry } from "@grammyjs/auto-retry";
import { Bot, GrammyError, HttpError } from "grammy";
import { getChildLogger } from "../logging.js";
import { sleep } from "../utils.js";
import { TELEGRAM_REQUEST_TIMEOUT_SECONDS } from "./constants.js";
import { getTelegramMenuCommands } from "./control-commands.js";
import type { BotInfo } from "./types.js";

export type TelegramBotOptions = {
	token: string;
	verbose?: boolean;
};

export type TelegramBotInstance = {
	bot: Bot;
	botInfo: BotInfo;
};

/**
 * Create and configure a Telegram bot instance.
 */
export async function createTelegramBot(options: TelegramBotOptions): Promise<TelegramBotInstance> {
	const logger = getChildLogger({ module: "telegram-client" });

	const bot = new Bot(options.token, {
		client: { timeoutSeconds: TELEGRAM_REQUEST_TIMEOUT_SECONDS },
	});

	// Auto-retry on rate limits (429) and server errors. autoRetry doubles its wait after a network
	// error up to 1 h, so an answer would stay undelivered long after an outage. The loop below
	// retries those at least once a minute. Not for getUpdates: the runner retries it.
	const retry = autoRetry({
		maxRetryAttempts: 5,
		maxDelaySeconds: 60,
		rethrowInternalServerErrors: false,
		rethrowHttpErrors: true,
	});
	bot.api.config.use(async (prev, method, payload, signal) => {
		if (method === "getUpdates") return prev(method, payload, signal);
		for (let delayMs = 3_000; ; delayMs = Math.min(delayMs * 2, 60_000)) {
			try {
				return await retry(prev, method, payload, signal);
			} catch (error) {
				if (!(error instanceof HttpError) || signal?.aborted) throw error;
			}
			await sleep(delayMs);
		}
	});

	// Error handling
	bot.catch((err) => {
		const ctx = err.ctx;
		const error = err.error;

		if (error instanceof GrammyError) {
			logger.error(
				{
					updateId: ctx.update.update_id,
					description: error.description,
					code: error.error_code,
				},
				"Grammy error",
			);
		} else if (error instanceof HttpError) {
			logger.error(
				{
					updateId: ctx.update.update_id,
					error: String(error),
				},
				"HTTP error",
			);
		} else {
			logger.error(
				{
					updateId: ctx.update.update_id,
					error: String(error),
				},
				"Unknown error",
			);
		}
	});

	// Get bot info to confirm token validity
	const me = await bot.api.getMe();
	logger.info({ botId: me.id, username: me.username }, "bot authenticated");

	return { bot, botInfo: me };
}

export async function syncTelegramCommandMenu(bot: Bot): Promise<void> {
	const logger = getChildLogger({ module: "telegram-client" });

	try {
		// Private chat scope: all domain roots + shortcuts
		const privateCommands = getTelegramMenuCommands("private");
		await bot.api.setMyCommands(privateCommands, {
			scope: { type: "all_private_chats" },
		});

		// Group chat scope: minimal set
		const groupCommands = getTelegramMenuCommands("group");
		await bot.api.setMyCommands(groupCommands, {
			scope: { type: "all_group_chats" },
		});

		// Default scope (fallback): private commands
		await bot.api.setMyCommands(privateCommands);

		logger.info(
			{ privateCount: privateCommands.length, groupCount: groupCommands.length },
			"telegram command menu synced (scoped)",
		);
	} catch (err) {
		logger.warn({ error: String(err) }, "failed to sync telegram command menu");
	}
}

/**
 * Validate a bot token by attempting to get bot info.
 */
export async function validateBotToken(token: string): Promise<BotInfo | null> {
	try {
		const bot = new Bot(token);
		const me = await bot.api.getMe();
		return me;
	} catch {
		return null;
	}
}

/**
 * Format bot info for display.
 */
export function formatBotInfo(botInfo: BotInfo): string {
	const parts = [`Bot: ${botInfo.first_name}`];
	if (botInfo.username) {
		parts.push(`(@${botInfo.username})`);
	}
	parts.push(`[ID: ${botInfo.id}]`);
	return parts.join(" ");
}
