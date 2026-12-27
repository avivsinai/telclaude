import { type Api, Bot } from "grammy";
import { readEnv } from "../env.js";
import { redactSecrets } from "../security/output-filter.js";
import { sendApprovalCard } from "./cards/create-helpers.js";
import { initCardSystem } from "./cards/init.js";
import { TELEGRAM_REQUEST_TIMEOUT_SECONDS } from "./constants.js";

export type SideEffectApprovalNotification = {
	readonly chatId: number;
	readonly nonce: string;
	readonly domain: string;
	readonly service: string;
	readonly action: string;
};

let configuredTelegramApi: Promise<Api> | null = null;

export async function sendConfiguredSideEffectApprovalNotificationCard(
	input: SideEffectApprovalNotification,
): Promise<void> {
	if (!configuredTelegramApi) {
		configuredTelegramApi = readEnv().then(({ telegramBotToken }) => {
			initCardSystem();
			return new Bot(telegramBotToken, {
				client: { timeoutSeconds: TELEGRAM_REQUEST_TIMEOUT_SECONDS },
			}).api;
		});
	}
	await sendSideEffectApprovalNotificationCard(await configuredTelegramApi, input);
}

export async function sendSideEffectApprovalNotificationCard(
	api: Api,
	input: SideEffectApprovalNotification,
): Promise<void> {
	const service = redactSecrets(input.service);
	const action = redactSecrets(input.action);
	const nonce = redactSecrets(input.nonce);
	// A hex code can contain a digit run that looks like an identity number.
	if (nonce !== input.nonce) throw new Error("approval code cannot be shown after redaction");
	await sendApprovalCard(api, input.chatId, {
		title: redactSecrets("Approval required"),
		body: redactSecrets(
			[
				`Domain: ${input.domain}`,
				`Action: ${service}.${action}`,
				"This card does not show message text, medical details, submitted values or account identifiers.",
				`Approve with /approve ${nonce}`,
			].join("\n"),
		),
		nonce,
		actorScope: `chat:${input.chatId}`,
		notificationOnly: true,
	});
}
