#!/usr/bin/env node

import type { Command } from "commander";
import { createProgram } from "./cli/program.js";
import { setConfigPath } from "./config/path.js";
import { setVerbose } from "./globals.js";
import { closeLogger, getLogger } from "./logging.js";
import { closeDb } from "./storage/db.js";

interface LazyCommand {
	/** Every name and alias that `load` registers on its parent. */
	names: string[];
	/** `rest` holds the arguments after the command name. */
	load: (parent: Command, rest: string[]) => Promise<void>;
}

function group(name: string, description: string, commands: LazyCommand[]): LazyCommand {
	return {
		names: [name],
		load: (parent, rest) =>
			registerNamed(parent.command(name).description(description), commands, rest),
	};
}

/**
 * Register the command that the arguments name, so that only its module is loaded. Without a known
 * name (help, a typo) register all of them, because the output lists them in table order.
 */
async function registerNamed(
	parent: Command,
	commands: LazyCommand[],
	[name, ...rest]: string[],
): Promise<void> {
	const named = commands.find((command) => command.names.includes(name));
	if (named) return named.load(parent, rest);
	for (const command of commands) {
		await command.load(parent, []);
	}
}

const COMMANDS: LazyCommand[] = [
	{
		names: ["onboard"],
		load: async (parent) => (await import("./commands/onboard.js")).registerOnboardCommand(parent),
	},
	{
		names: ["relay"],
		load: async (parent) => (await import("./commands/relay.js")).registerRelayCommand(parent),
	},
	{
		names: ["status"],
		load: async (parent) => (await import("./commands/status.js")).registerStatusCommand(parent),
	},
	{
		names: ["doctor"],
		load: async (parent) => (await import("./commands/doctor.js")).registerDoctorCommand(parent),
	},
	{
		names: ["runtimes"],
		load: async (parent) =>
			(await import("./commands/runtimes.js")).registerRuntimesCommand(parent),
	},
	{
		names: ["hermes"],
		load: async (parent) => (await import("./commands/hermes.js")).registerHermesCommand(parent),
	},
	{
		names: ["hermes-skills"],
		load: async (parent) =>
			(await import("./commands/hermes-skills.js")).registerHermesSkillsCommand(parent),
	},
	{
		names: ["curator"],
		load: async (parent) => (await import("./commands/curator.js")).registerCuratorCommand(parent),
	},
	{
		names: ["browser"],
		load: async (parent) => (await import("./commands/browser.js")).registerBrowserCommand(parent),
	},
	{
		names: ["send"],
		load: async (parent) => (await import("./commands/send.js")).registerSendCommand(parent),
	},
	{
		names: ["sessions"],
		load: async (parent) =>
			(await import("./commands/sessions.js")).registerSessionsCommand(parent),
	},
	{
		names: ["identity"],
		load: async (parent) =>
			(await import("./commands/link.js")).registerIdentitySubcommands(
				parent.command("identity").description("Manage identity links"),
			),
	},
	{
		names: ["household"],
		load: async (parent) =>
			(await import("./commands/household.js")).registerHouseholdCommand(
				parent.command("household").description("Inspect household product state"),
			),
	},
	group("auth", "Authentication and authorization", [
		{
			names: ["totp-setup"],
			load: async (parent) =>
				(await import("./commands/totp-setup.js")).registerTOTPSetupCommand(parent),
		},
		{
			names: ["totp-disable"],
			load: async (parent) =>
				(await import("./commands/totp-disable.js")).registerTOTPDisableCommand(parent),
		},
		{
			names: ["force-reauth"],
			load: async (parent) =>
				(await import("./commands/access-control.js")).registerForceReauthSubcommand(parent),
		},
		{
			names: ["oauth"],
			load: async (parent) => (await import("./commands/oauth.js")).registerOAuthCommand(parent),
		},
	]),
	group("secrets", "Manage API keys and credentials", [
		{
			names: ["setup-openai", "login-openai"],
			load: async (parent) =>
				(await import("./commands/setup-openai.js")).registerSetupOpenAICommand(parent),
		},
		{
			names: ["setup-brave", "login-brave"],
			load: async (parent) =>
				(await import("./commands/setup-brave.js")).registerSetupBraveCommand(parent),
		},
		{
			names: ["setup-git", "git-identity"],
			load: async (parent) =>
				(await import("./commands/setup-git.js")).registerSetupGitCommand(parent),
		},
		{
			names: ["setup-github-app"],
			load: async (parent) =>
				(await import("./commands/setup-github-app.js")).registerSetupGitHubAppCommand(parent),
		},
		{
			names: ["setup-google"],
			load: async (parent) =>
				(await import("./commands/setup-google.js")).registerSetupGoogleCommand(parent),
		},
	]),
	group("skills", "Manage telclaude skills", [
		{
			names: ["import-openclaw", "scan"],
			load: async (parent) =>
				(await import("./commands/skills-import.js")).registerSkillsImportSubcommands(parent),
		},
		{
			names: ["promote", "drafts"],
			load: async (parent) =>
				(await import("./commands/skills-promote.js")).registerSkillsPromoteSubcommands(parent),
		},
		{
			names: ["scaffold"],
			load: async (parent) =>
				(await import("./commands/skill-scaffold.js")).registerSkillsScaffoldSubcommand(parent),
		},
		{
			names: ["doctor"],
			load: async (parent) =>
				(await import("./commands/skills-doctor.js")).registerSkillsDoctorSubcommand(parent),
		},
		{
			names: ["sign", "verify"],
			load: async (parent) =>
				(await import("./commands/skills-sign.js")).registerSkillsSignSubcommands(parent),
		},
	]),
	{
		names: ["gateway"],
		load: async (parent) => (await import("./commands/gateway.js")).registerGatewayCommand(parent),
	},
	{
		names: ["pairing"],
		load: async (parent) => (await import("./commands/pairing.js")).registerPairingCommand(parent),
	},
	{
		names: ["admin"],
		load: async (parent) =>
			(await import("./commands/access-control.js")).registerAdminSubcommands(
				parent.command("admin").description("Access control and moderation"),
			),
	},
	{
		names: ["providers"],
		load: async (parent) =>
			(await import("./commands/providers.js")).registerProvidersCommandGroup(
				parent.command("providers").description("Manage external providers"),
			),
	},
	{
		names: ["plugins"],
		load: async (parent) =>
			(await import("./commands/plugins.js")).registerPluginsCommandGroup(
				parent
					.command("plugins")
					.description("Manage plugin package acquisition in persona-scoped profiles"),
			),
	},
	group("dev", "Development and diagnostic tools", [
		{
			names: ["doctor"],
			load: async (parent) => (await import("./commands/doctor.js")).registerDoctorCommand(parent),
		},
		{
			names: ["diagnose-sandbox-network"],
			load: async (parent) =>
				(
					await import("./commands/diagnose-sandbox-network.js")
				).registerDiagnoseSandboxNetworkCommand(parent),
		},
		{
			names: ["quickstart"],
			load: async (parent) =>
				(await import("./commands/quickstart.js")).registerQuickstartCommand(parent),
		},
		{
			names: ["keygen"],
			load: async (parent) => (await import("./commands/keygen.js")).registerKeygenCommand(parent),
		},
		{
			names: ["network"],
			load: async (parent) =>
				(await import("./commands/network.js")).registerNetworkCommand(parent),
		},
		{
			names: ["git-test"],
			load: async (parent) =>
				(await import("./commands/git-test.js")).registerGitTestCommand(parent),
		},
	]),
	group("maintenance", "System maintenance and daemons", [
		{
			names: ["reset-auth"],
			load: async (parent) =>
				(await import("./commands/reset-auth.js")).registerResetAuthCommand(parent),
		},
		{
			names: ["reset-db"],
			load: async (parent) =>
				(await import("./commands/reset-db.js")).registerResetDbCommand(parent),
		},
		{
			names: ["vault-daemon"],
			load: async (parent) =>
				(await import("./commands/vault-daemon.js")).registerVaultDaemonCommand(parent),
		},
		{
			names: ["totp-daemon"],
			load: async (parent) =>
				(await import("./commands/totp-daemon.js")).registerTOTPDaemonCommand(parent),
		},
		{
			names: ["cron"],
			load: async (parent) => (await import("./commands/cron.js")).registerCronCommand(parent),
		},
		{
			names: ["vault"],
			load: async (parent) => (await import("./commands/vault.js")).registerVaultCommand(parent),
		},
		{
			names: ["webhooks"],
			load: async (parent) =>
				(await import("./commands/webhooks.js")).registerWebhooksCommand(parent),
		},
		{
			names: ["skill-manage"],
			load: async (parent) =>
				(await import("./commands/skill-manage.js")).registerSkillManageSubcommands(parent),
		},
	]),
	{
		names: ["approvals"],
		load: async (parent) =>
			(await import("./commands/approvals.js")).registerApprovalsCommand(parent),
	},
	{
		names: ["dashboard"],
		load: async (parent) =>
			(await import("./commands/dashboard.js")).registerDashboardCommand(parent),
	},
	{
		names: ["exec-policy"],
		load: async (parent) =>
			(await import("./commands/exec-policy.js")).registerExecPolicyCommand(parent),
	},
	{
		names: ["fetch-attachment"],
		load: async (parent) =>
			(await import("./commands/fetch-attachment.js")).registerFetchAttachmentCommand(parent),
	},
	{
		names: ["send-attachment"],
		load: async (parent) =>
			(await import("./commands/send-attachment.js")).registerSendAttachmentCommand(parent),
	},
	{
		names: ["send-file"],
		load: async (parent) =>
			(await import("./commands/send-file.js")).registerSendFileCommand(parent),
	},
	{
		names: ["send-local-file"],
		load: async (parent) =>
			(await import("./commands/send-local-file.js")).registerSendLocalFileCommand(parent),
	},
	{
		names: ["generate-image"],
		load: async (parent) =>
			(await import("./commands/generate-image.js")).registerGenerateImageCommand(parent),
	},
	{
		names: ["text-to-speech", "tts"],
		load: async (parent) =>
			(await import("./commands/text-to-speech.js")).registerTextToSpeechCommand(parent),
	},
	{
		names: ["skill-path"],
		load: async (parent) =>
			(await import("./commands/skill-path.js")).registerSkillPathCommand(parent),
	},
	{
		names: ["provider-query"],
		load: async (parent) =>
			(await import("./commands/provider-query.js")).registerProviderQueryCommand(parent),
	},
	{
		names: ["provider-health"],
		load: async (parent) =>
			(await import("./commands/provider-health.js")).registerProviderHealthCommand(parent),
	},
	{
		names: ["git-credential"],
		load: async (parent) =>
			(await import("./commands/git-credential.js")).registerGitCredentialCommand(parent),
	},
	{
		names: ["git-proxy-init"],
		load: async (parent) =>
			(await import("./commands/git-proxy-init.js")).registerGitProxyInitCommand(parent),
	},
	{
		names: ["memory"],
		load: async (parent) => (await import("./commands/memory.js")).registerMemoryCommands(parent),
	},
	{
		names: ["summarize"],
		load: async (parent) =>
			(await import("./commands/summarize.js")).registerSummarizeCommand(parent),
	},
	{
		names: ["background"],
		load: async (parent) =>
			(await import("./commands/background.js")).registerBackgroundCommand(parent),
	},
];

const program = createProgram();

program.hook("preAction", (_program, command) => {
	const opts = program.opts();
	if (opts.config) {
		setConfigPath(opts.config);
	}
	if (opts.verbose) {
		setVerbose(true);
	}
	try {
		getLogger();
	} catch (err) {
		// Every command refuses a broken config, except the one that must explain it.
		if (!isConfigDoctor(command)) throw err;
	}
});

/** `doctor` and `dev doctor`, but not `hermes doctor`, `providers doctor` or `skills doctor`. */
function isConfigDoctor(command: Command): boolean {
	return (
		command.name() === "doctor" && (command.parent === program || command.parent?.name() === "dev")
	);
}

async function main(): Promise<void> {
	// A separate program finds the command name, because parsing changes option state.
	const { operands } = createProgram().parseOptions(process.argv.slice(2));
	await registerNamed(program, COMMANDS, operands);
	await program.parseAsync();
}

main()
	.catch((err) => {
		// Commander prints some errors itself; keep this minimal.
		console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
		process.exitCode = 1;
	})
	.finally(() => {
		// Close handles that keep the event loop alive.
		closeDb();
		closeLogger();
		// Force exit after a short grace period — fetch() keep-alive connections
		// can keep the event loop alive indefinitely in one-shot CLI commands.
		// Daemons (relay, agent, totp-daemon, vault-daemon) never reach .finally()
		// during normal operation since their parseAsync() never resolves.
		// Use 500ms grace to allow stdout/stderr to flush on slow pipes. The timer is unref'd, so a
		// command that leaves nothing open exits at once.
		setTimeout(() => process.exit(process.exitCode ?? 0), 500).unref();
	});
