import fsSync from "node:fs";
import path from "node:path";
import type { Command } from "commander";
import { loadConfig, type TelclaudeConfig } from "../config/config.js";
import {
	getOperatorProfile,
	resolveHouseholdEmergencyActivation,
	resolveHouseholdMediaActivation,
	resolveWhatsAppHouseholdBindingById,
} from "../config/profiles.js";
import { warnAboutIgnoredOverlayKeys } from "../config/runtime-overlay.js";
import { executeCronAction } from "../cron/actions.js";
import { sendCronFailureAlert } from "../cron/failure-alert.js";
import { startCronScheduler } from "../cron/scheduler.js";
import {
	getCronCoverage,
	getCronStatusSummary,
	resetRunningCronJobs,
	syncHouseholdMetricsDigestCron,
} from "../cron/store.js";
import { readEnv } from "../env.js";
import { setVerbose } from "../globals.js";
import { TelclaudeEdgeRuntime } from "../hermes/edge-adapter-runtime.js";
import {
	createTelclaudeMcpSideEffectApprovalVerifier,
	generateTelclaudeMcpSideEffectApprovalToken,
	TelclaudeMcpSideEffectJtiStore,
} from "../hermes/mcp/approval-token.js";
import { hermesMcpAuthorityRegistry } from "../hermes/mcp/authority-registry.js";
import {
	createTelclaudeMcpLedgerExecuteDependencies,
	type TelclaudeMcpSideEffectApprovalTokenResolver,
} from "../hermes/mcp/ledger-execute.js";
import {
	createTelclaudeLiveMcpProbeAdminStarter,
	readTelclaudeLiveMcpAdminConfig,
} from "../hermes/mcp/live-admin.js";
import {
	createStoredAttachmentOutboundMediaResolver,
	createTelclaudeLiveMcpRelayClients,
} from "../hermes/mcp/live-relay-clients.js";
import {
	readTelclaudeLiveMcpRuntimeConfig,
	startTelclaudeLiveMcpRuntime,
} from "../hermes/mcp/live-runtime.js";
import {
	requestTelclaudeLiveMcpSideEffectApproval,
	setTelclaudeLiveMcpSideEffectApprovalBinding,
} from "../hermes/mcp/live-side-effect-approvals.js";
import {
	createProviderSidecarApprovalTokenIssuer,
	type ProviderSidecarApprovalTokenSigner,
} from "../hermes/mcp/provider-sidecar-token.js";
import { createSideEffectHumanApprovalController } from "../hermes/mcp/side-effect-human-approval.js";
import { createTelclaudeMcpSideEffectLedger } from "../hermes/mcp/side-effect-ledger.js";
import { setHermesPrivateRuntimeMcpAuthorityActivation } from "../hermes/private-execute.js";
import { createRelayConversationStore } from "../hermes/relay-conversation-store.js";
import { hermesTurnQueue } from "../hermes/turn-queue.js";
import { createHouseholdMetricsDigestExecutor } from "../household-metrics/digest.js";
import { configureHouseholdMetrics } from "../household-metrics/store.js";
import { resolveHouseholdReminderContext } from "../household-reminders/binding.js";
import {
	createHouseholdReminderFireExecutor,
	createHouseholdReminderFirePreparation,
	createHouseholdReminderScheduledExecution,
	readHouseholdReminderKillSwitches,
	resolveHouseholdReminderLiveDeliveryTarget,
} from "../household-reminders/fire-executor.js";
import { reconcileHouseholdReminderBindings } from "../household-reminders/reconcile.js";
import { renderHouseholdReminderBody } from "../household-reminders/render.js";
import { getHouseholdReminderFire } from "../household-reminders/store.js";
import { createHouseholdReminderSystemOriginAuthorizer } from "../household-reminders/system-origin-authorizer.js";
import { createHouseholdReminderSystemOriginPolicyRevalidator } from "../household-reminders/system-origin-policy.js";
import { installUnhandledRejectionHandler } from "../infra/unhandled-rejections.js";
import { getChildLogger } from "../logging.js";
import { saveMediaBuffer } from "../media/store.js";
import {
	checkProviderHealth,
	type HealthCheckResult,
	logProviderHealthResults,
	resolveProviderStartupHealthPolicy,
} from "../providers/provider-health.js";
import { refreshExternalProviderSkill } from "../providers/provider-skill.js";
import { startAnthropicOauthRefreshScheduler } from "../relay/anthropic-proxy.js";
import { generateApprovalToken } from "../relay/approval-token.js";
import { createAttachmentQuarantineStore } from "../relay/attachment-quarantine-store.js";
import { startAttachmentQuarantineSweeper } from "../relay/attachment-quarantine-sweeper.js";
import { createBrowserActDriverFactory } from "../relay/browser-act-driver.js";
import {
	BrowserActExecutor,
	type BrowserActExecutorPool,
	createBrowserActScreenshotSink,
} from "../relay/browser-act-executor.js";
import { createBrowserActExecutorSurface } from "../relay/browser-act-relay-surface.js";
import { BrowserActSessionPool } from "../relay/browser-act-session-pool.js";
import {
	BrowserBroker,
	createPlaywrightBrowserDriver,
	resolveBrowserBrokerConfig,
} from "../relay/browser-broker.js";
import { startBrowserConnectProxy } from "../relay/browser-connect-proxy.js";
import { resolveBrowserConnectProxyStartup } from "../relay/browser-context-token.js";
import { resolveBrowserCookieStore } from "../relay/browser-cookie-store.js";
import {
	createSessionAwareBrowseExecutor,
	parseBrowserCatastrophicDomains,
} from "../relay/browser-session-resolver.js";
import { bufferStartupReady, startCapabilityServer } from "../relay/capabilities.js";
import { createAgentMailConnector } from "../relay/channels/agentmail-connector.js";
import { createAgentMailSender } from "../relay/channels/agentmail-sender.js";
import { createCustomWebhookConnector } from "../relay/channels/custom-webhook-connector.js";
import {
	buildCustomWebhookTargetResolver,
	createCustomWebhookSender,
} from "../relay/channels/custom-webhook-sender.js";
import { createDiscordConnector } from "../relay/channels/discord-connector.js";
import { createDiscordSender } from "../relay/channels/discord-sender.js";
import { createSlackConnector } from "../relay/channels/slack-connector.js";
import { createSlackSender } from "../relay/channels/slack-sender.js";
import type { EdgeChannelConnector } from "../relay/edge-channel-connector.js";
import { createDefaultEdgeOutboundExecutorRegistry } from "../relay/edge-outbound-executor-registry.js";
import { createEmailConnector } from "../relay/email/connector.js";
import { createGmailEmailTransport } from "../relay/email/gmail-transport.js";
import { startGitProxyServer } from "../relay/git-proxy.js";
import { createHouseholdEmergencyControlPolicyStore } from "../relay/household-emergency-control-policy.js";
import { createHouseholdEmergencyControlSender } from "../relay/household-emergency-control-sender.js";
import { createHouseholdEmergencyNotifier } from "../relay/household-emergency-notifier.js";
import { startHttpCredentialProxy } from "../relay/http-credential-proxy.js";
import { createMediaActionConfirmationControlPolicyStore } from "../relay/media-action-confirmation-control-policy.js";
import { createMediaActionConfirmationControlSender } from "../relay/media-action-confirmation-control-sender.js";
import { mediaActionConfirmationCopy } from "../relay/media-action-confirmation-copy.js";
import { createMediaActionConfirmationDispatcher } from "../relay/media-action-confirmation-dispatcher.js";
import { createMediaActionConfirmationStore } from "../relay/media-action-confirmation-store.js";
import {
	createOutboundDeliveryDispatcher,
	createOutboundDeliveryFailureClassifier,
} from "../relay/outbound-delivery-dispatcher.js";
import {
	createProviderChallengeControlPolicyStore,
	createProviderChallengeControlSender,
} from "../relay/provider-challenge-control-sender.js";
import {
	createConfiguredProviderChallengeSidecar,
	createWhatsAppProviderChallengeResponder,
} from "../relay/provider-challenge-sidecar.js";
import { providerChallengeTurnControl } from "../relay/provider-challenge-turn-control.js";
import {
	createProviderLoginCoordinator,
	setConfiguredProviderLoginCoordinator,
} from "../relay/provider-login-coordinator.js";
import { proxyProviderRequest } from "../relay/provider-proxy.js";
import { createReminderConfirmationControlPolicyStore } from "../relay/reminder-confirmation-control-policy.js";
import { createReminderConfirmationControlSender } from "../relay/reminder-confirmation-control-sender.js";
import { initTokenManager } from "../relay/token-manager.js";
import { createWhatsAppHouseholdReplyBindingResolver } from "../relay/whatsapp-household-bindings.js";
import { dispatchWhatsAppInboundToHermes } from "../relay/whatsapp-inbound-dispatcher.js";
import { setDefaultWhatsAppInboundBridgeOptions } from "../relay/whatsapp-inbound-http.js";
import {
	createWhatsAppInboundReplyPolicyStore,
	createWhatsAppInboundReplySender,
} from "../relay/whatsapp-inbound-reply.js";
import { createWhatsAppMediaActionConfirmationInterceptor } from "../relay/whatsapp-media-action-confirmation-interceptor.js";
import { createWhatsAppProviderChallengeInterceptor } from "../relay/whatsapp-provider-challenge-interceptor.js";
import { createWhatsAppReminderConfirmationInterceptor } from "../relay/whatsapp-reminder-confirmation-interceptor.js";
import {
	buildAllowedDomainNames,
	buildAllowedDomains,
	DEFAULT_NETWORK_CONFIG,
	getNetworkIsolationSummary,
	getSandboxMode,
} from "../sandbox/index.js";
import { isTOTPDaemonAvailable } from "../security/totp.js";
import { ensureActivityLogTable } from "../social/activity-log.js";
import {
	createSocialClient,
	handleSocialHeartbeat,
	startSocialScheduler,
} from "../social/index.js";
import { getEnabledSocialServices, isAutomaticHeartbeatEnabled } from "../social/service-config.js";
import { getServiceRevision, getServiceVersion } from "../system-metadata.js";
import { sendAdminAlert } from "../telegram/admin-alert.js";
import { type MonitorOptions, monitorTelegramProvider } from "../telegram/auto-reply.js";
import { handlePrivateHeartbeat } from "../telegram/heartbeat.js";
import { sendConfiguredSideEffectApprovalNotificationCard } from "../telegram/side-effect-approval-notification.js";
import { CONFIG_DIR } from "../utils.js";
import { isVaultAvailable, VaultClient } from "../vault-daemon/index.js";
import { startWebhookServer } from "../webhooks/server.js";
import { findInstalledSkills } from "./doctor-helpers.js";

const logger = getChildLogger({ module: "cmd-relay" });
export const HOUSEHOLD_MEDIA_CONFIRMATION_KEY_ENV = "TELCLAUDE_HOUSEHOLD_MEDIA_CONFIRMATION_KEY";

export function resolveConfiguredHouseholdMediaActivation(
	config: TelclaudeConfig,
	env: NodeJS.ProcessEnv = process.env,
) {
	return resolveHouseholdMediaActivation(config, env[HOUSEHOLD_MEDIA_CONFIRMATION_KEY_ENV]?.trim());
}

export type RelayOptions = {
	verbose?: boolean;
	dryRun?: boolean;
	probeNoTelegram?: boolean;
	profile?: "simple" | "strict" | "test";
};

export function buildRelayTelegramMonitorOptions(input: {
	readonly verbose?: boolean;
	readonly abortSignal: AbortSignal;
	readonly securityProfile: "simple" | "strict" | "test";
	readonly dryRun: boolean;
	readonly onReady: () => void;
	readonly mcpConversationStore?: MonitorOptions["mcpConversationStore"];
}): MonitorOptions {
	return {
		verbose: input.verbose ?? false,
		keepAlive: true,
		abortSignal: input.abortSignal,
		securityProfile: input.securityProfile,
		dryRun: input.dryRun,
		onReady: input.onReady,
		...(input.mcpConversationStore ? { mcpConversationStore: input.mcpConversationStore } : {}),
	};
}

export function shouldValidateTelegramEnv(input: { readonly probeNoTelegram?: boolean }): boolean {
	return !input.probeNoTelegram;
}

export function validateProbeNoTelegramRelayMode(input: {
	readonly probeNoTelegram?: boolean;
	readonly dryRun?: boolean;
	readonly liveMcpEnabled?: boolean;
	readonly liveMcpAdminEnabled?: boolean;
}): string | null {
	if (!input.probeNoTelegram) return null;
	if (!input.dryRun) return "--probe-no-telegram requires --dry-run";
	if (!input.liveMcpEnabled) {
		return "--probe-no-telegram requires TELCLAUDE_HERMES_LIVE_MCP_ENABLED=1";
	}
	if (!input.liveMcpAdminEnabled) {
		return "--probe-no-telegram requires TELCLAUDE_HERMES_LIVE_MCP_ADMIN_ENABLED=1";
	}
	return null;
}

export function handleProviderStartupHealth(
	results: HealthCheckResult[],
	requireHealthyProviders?: boolean,
): void {
	const policy = resolveProviderStartupHealthPolicy(results, requireHealthyProviders);
	if (policy.exitCode === 0) return;

	const summary = `Provider health check failed: ${policy.summary}`;
	if (policy.shouldExit) {
		console.error(summary);
		process.exit(policy.exitCode);
		return;
	}

	console.warn(summary);
	console.warn(
		"Provider health degraded; continuing startup. Set TELCLAUDE_REQUIRE_HEALTHY_PROVIDERS=1 to require healthy providers.",
	);
}

export function registerRelayCommand(program: Command): void {
	program
		.command("relay")
		.description("Start the Telegram relay with auto-reply")
		.option("--dry-run", "Don't actually send replies (for testing)")
		.option(
			"--probe-no-telegram",
			"Local Hermes live-probe mode: keep relay/MCP services up without connecting to Telegram",
		)
		.option("--profile <profile>", "Security profile: simple, strict, or test (overrides config)")
		.action(async (opts: RelayOptions) => {
			installUnhandledRejectionHandler("relay");

			const verbose = program.opts().verbose || opts.verbose;

			if (verbose) {
				setVerbose(true);
			}

			try {
				warnAboutIgnoredOverlayKeys();
				const cfg = loadConfig();
				configureHouseholdMetrics({ enabled: cfg.householdMetrics.enabled });
				const householdEmergencyActivation = resolveHouseholdEmergencyActivation(cfg);
				const householdMediaActivation = resolveConfiguredHouseholdMediaActivation(cfg);
				const additionalDomains = cfg.security?.network?.additionalDomains ?? [];
				const allowedDomainNames = buildAllowedDomainNames(additionalDomains);
				const allowedDomains = buildAllowedDomains(additionalDomains);
				if (shouldValidateTelegramEnv(opts)) {
					await readEnv(); // Validates Telegram environment variables for normal relay mode.
				}
				const schedulerHandles: Array<{ stop: () => void | Promise<void> }> = [];
				const liveMcpAdminConfig = readTelclaudeLiveMcpAdminConfig();
				const liveMcpRuntimeConfig = readTelclaudeLiveMcpRuntimeConfig();
				const liveMcpProviderWriteApproverActorId =
					process.env.TELCLAUDE_HERMES_PROVIDER_WRITE_APPROVER_ACTOR_ID?.trim();
				const liveMcpOutboundApproverActorId =
					process.env.TELCLAUDE_HERMES_OUTBOUND_APPROVER_ACTOR_ID?.trim();
				const liveMcpBrowserWriteApproverActorId =
					process.env.TELCLAUDE_HERMES_BROWSER_WRITE_APPROVER_ACTOR_ID?.trim();
				const vaultSocketPath = process.env.TELCLAUDE_VAULT_SOCKET;
				const vaultAvailable = await isVaultAvailable(
					vaultSocketPath ? { socketPath: vaultSocketPath } : undefined,
				);
				const probeNoTelegramError = validateProbeNoTelegramRelayMode({
					probeNoTelegram: opts.probeNoTelegram,
					dryRun: opts.dryRun ?? false,
					liveMcpEnabled: liveMcpRuntimeConfig.enabled,
					liveMcpAdminEnabled: liveMcpAdminConfig.enabled,
				});
				if (probeNoTelegramError) {
					console.error(`\n❌ HERMES LIVE-PROBE ERROR: ${probeNoTelegramError}.\n`);
					console.error(
						"--probe-no-telegram is a local evidence harness only. It does not prove Telegram connectivity.",
					);
					process.exit(1);
				}

				// SECURITY: Block dangerous defaultTier=FULL_ACCESS config
				if (cfg.security?.permissions?.defaultTier === "FULL_ACCESS") {
					console.error("\n❌ SECURITY ERROR: defaultTier=FULL_ACCESS is not allowed.\n");
					console.error(
						"Setting defaultTier to FULL_ACCESS would give unrestricted access to ALL users,",
					);
					console.error(
						"bypassing all security controls. This is almost certainly not what you want.\n",
					);
					console.error("Instead, assign FULL_ACCESS to specific users:");
					console.error('  "permissions": {');
					console.error('    "defaultTier": "READ_ONLY",');
					console.error('    "users": {');
					console.error('      "tg:YOUR_CHAT_ID": { "tier": "FULL_ACCESS" }');
					console.error("    }");
					console.error("  }\n");
					process.exit(1);
				}

				// SECURITY: Warn on fallbackOnTimeout=allow
				if (cfg.security?.observer?.fallbackOnTimeout === "allow") {
					console.warn("\n⚠️  WARNING: security.observer.fallbackOnTimeout=allow is risky.\n");
					console.warn(
						"If the security observer times out, requests will be ALLOWED without review.",
					);
					console.warn("An attacker could DoS the observer to bypass security checks.");
					console.warn('Consider using "block" (safer) or "escalate" instead.\n');
				}

				// Determine effective security profile (CLI flag overrides config)
				const effectiveProfile = opts.profile ?? cfg.security?.profile ?? "simple";

				// SECURITY: Warn about test profile
				if (effectiveProfile === "test") {
					console.warn("\n⚠️  WARNING: Using 'test' security profile - NO SECURITY ENFORCEMENT.\n");
					console.warn(
						"This profile is for testing only and should NEVER be used in production.\n",
					);
				}

				console.log("Starting Telclaude relay...");
				console.log(`Security profile: ${effectiveProfile}`);
				if (effectiveProfile === "strict") {
					console.log(
						`  Observer: ${cfg.security?.observer?.enabled !== false ? "enabled" : "disabled"}`,
					);
					console.log("  Approvals: enabled");
				}
				console.log("  Rate limiting: enabled");
				console.log(
					`  Audit logging: ${cfg.security?.audit?.enabled !== false ? "enabled" : "disabled"}`,
				);
				console.log("  Secret filtering: enabled (CORE patterns + entropy detection)");

				const capabilitiesEnabled = process.env.TELCLAUDE_CAPABILITIES_ENABLED !== "0";
				if (capabilitiesEnabled) {
					if (vaultAvailable) {
						schedulerHandles.push(startAnthropicOauthRefreshScheduler());
						console.log("  Anthropic OAuth refresh: enabled (proactive vault refresh)");
					} else {
						console.log("  Anthropic OAuth refresh: disabled (vault daemon not running)");
					}

					startGitProxyServer();
					console.log("  Git proxy: enabled (transparent auth injection)");

					const browserProxyDecision = resolveBrowserConnectProxyStartup();
					if (browserProxyDecision.action === "start") {
						const browserConnectProxy = startBrowserConnectProxy({
							contextVerifier: browserProxyDecision.contextVerifier,
						});
						schedulerHandles.push(browserConnectProxy);
						console.log("  Browser CONNECT proxy: enabled (no TLS MITM, context-token verified)");
					} else if (browserProxyDecision.action === "fail-closed") {
						console.log(
							`  Browser CONNECT proxy: disabled (fail-closed: ${browserProxyDecision.reason})`,
						);
					} else {
						console.log("  Browser CONNECT proxy: disabled");
					}

					if (vaultAvailable) {
						startHttpCredentialProxy({ vaultSocketPath });
						console.log("  HTTP proxy: enabled (credential injection via vault)");

						const tokenInit = await initTokenManager();
						if (tokenInit) {
							console.log("  Session tokens: enabled (Ed25519 v3)");
						} else {
							console.log("  Session tokens: disabled (vault signing key unavailable)");
						}
					} else {
						console.log("  HTTP proxy: disabled (vault daemon not running)");
					}
				} else {
					console.log("  Capabilities: disabled");
				}

				const liveMcpSideEffectApprovals =
					liveMcpRuntimeConfig.enabled && vaultAvailable
						? createLiveMcpSideEffectApprovalKit(vaultSocketPath)
						: null;
				const liveMcpConversationStore = createRelayConversationStore();
				const reminderReconciliation = reconcileHouseholdReminderBindings(
					cfg,
					Date.now(),
					liveMcpConversationStore,
				);
				if (
					reminderReconciliation.bindingsRevoked > 0 ||
					reminderReconciliation.conversationsRevoked > 0
				) {
					logger.info(reminderReconciliation, "revoked stale household bindings");
				}
				const mediaActionConfirmationStore = householdMediaActivation.enabled
					? createMediaActionConfirmationStore({
							encryptionKey: householdMediaActivation.encryptionKey,
						})
					: null;
				const liveMcpLedger = createTelclaudeMcpSideEffectLedger({
					verifyApproval: liveMcpSideEffectApprovals?.verifyApproval ?? denyRelayLiveMcpApproval,
				});
				const liveMcpEdgeRuntime = new TelclaudeEdgeRuntime();
				const providerChallengeControlPolicyStore = createProviderChallengeControlPolicyStore({
					conversationStore: liveMcpConversationStore,
				});
				const householdEmergencyControlPolicyStore = householdEmergencyActivation.enabled
					? createHouseholdEmergencyControlPolicyStore({
							conversationStore: liveMcpConversationStore,
						})
					: null;
				const reminderConfirmationControlPolicyStore = createReminderConfirmationControlPolicyStore(
					{
						conversationStore: liveMcpConversationStore,
					},
				);
				const whatsAppInboundReplyPolicyStore = createWhatsAppInboundReplyPolicyStore({
					conversationStore: liveMcpConversationStore,
				});
				const mediaActionConfirmationControlPolicyStore = mediaActionConfirmationStore
					? createMediaActionConfirmationControlPolicyStore({
							conversationStore: liveMcpConversationStore,
						})
					: null;
				// tc_browse broker: live only when the browser overlay env is set
				// (TELCLAUDE_BROWSER_WS_ENDPOINT/_CONNECT_PROXY_URL/_PEER_ADDRESS/
				// _CONTEXT_TOKEN_SECRET). Otherwise omitted → tc_browse fails closed.
				const liveMcpBrowserBrokerConfig = resolveBrowserBrokerConfig();
				const liveMcpBrowserBroker = liveMcpBrowserBrokerConfig
					? new BrowserBroker(createPlaywrightBrowserDriver(), liveMcpBrowserBrokerConfig)
					: undefined;
				// M2: when a cookie-store key is provisioned, wrap the broker so the relay
				// resolves a persistent login per browse (never the model). Without the
				// key, browsing stays cookie-less. Catastrophic surfaces get fresh login.
				const liveMcpBrowserCookieStore = liveMcpBrowserBroker
					? resolveBrowserCookieStore(CONFIG_DIR)
					: null;
				const liveMcpBrowseExecutor =
					liveMcpBrowserBroker && liveMcpBrowserCookieStore
						? createSessionAwareBrowseExecutor(liveMcpBrowserBroker, liveMcpBrowserCookieStore, {
								catastrophicDomains: parseBrowserCatastrophicDomains(),
							})
						: liveMcpBrowserBroker;
				if (liveMcpBrowserBroker) {
					console.log(
						liveMcpBrowserCookieStore
							? "  tc_browse: enabled (broker + persistent-login store wired)"
							: "  tc_browse: enabled (broker wired; cookie-less — no session store key)",
					);
				}
				// S3 interactive browser acts (tc_browse_act_prepare / _execute). The
				// executor drives the SAME hardened tc-browser endpoint as the read-only
				// broker, but through a PERSISTENT context that survives the async approval
				// (createBrowserActDriverFactory). The commitment secret is an HKDF subkey of
				// the broker's per-context token secret. The surface resolves authority +
				// session the same way the browse path does (#171/#172). The committer the
				// ledger drives is the executor's own committer().
				const liveMcpBrowserWritePool: BrowserActExecutorPool | null = liveMcpBrowserBrokerConfig
					? new BrowserActSessionPool()
					: null;
				const liveMcpBrowserActExecutor =
					liveMcpBrowserBrokerConfig &&
					liveMcpBrowserWritePool &&
					liveMcpBrowserWriteApproverActorId
						? new BrowserActExecutor({
								driverFactory: createBrowserActDriverFactory({
									config: liveMcpBrowserBrokerConfig,
								}),
								pool: liveMcpBrowserWritePool,
								screenshotSink: createBrowserActScreenshotSink(saveMediaBuffer),
								contextTokenSecret: liveMcpBrowserBrokerConfig.contextTokenSecret,
								resolveApprover: () => liveMcpBrowserWriteApproverActorId,
							})
						: null;
				const liveMcpBrowserActSurface = liveMcpBrowserActExecutor
					? createBrowserActExecutorSurface({
							executor: liveMcpBrowserActExecutor,
							cookieStore: liveMcpBrowserCookieStore,
							catastrophicDomains: parseBrowserCatastrophicDomains(),
						})
					: undefined;
				const liveMcpBrowserWriteCommitter = liveMcpBrowserActExecutor?.committer();
				if (liveMcpBrowserActSurface) {
					console.log("  tc_browse_act_*: enabled (interactive write surface + committer wired)");
				} else if (liveMcpBrowserBrokerConfig && !liveMcpBrowserWriteApproverActorId) {
					console.log(
						"  tc_browse_act_*: disabled (TELCLAUDE_HERMES_BROWSER_WRITE_APPROVER_ACTOR_ID unset)",
					);
				}
				const liveMcpAttachmentQuarantineStore = createAttachmentQuarantineStore({
					durable: true,
				});
				const liveMcpAttachmentQuarantineSweeper = startAttachmentQuarantineSweeper({
					store: liveMcpAttachmentQuarantineStore,
					onSweep: ({ expired, orphanedFilesDeleted }) => {
						if (expired > 0 || orphanedFilesDeleted > 0) {
							logger.debug(
								{ expired, orphanedFilesDeleted },
								"Hermes live-MCP attachment quarantine swept",
							);
						}
					},
				});
				schedulerHandles.push(liveMcpAttachmentQuarantineSweeper);
				const householdReminderFailureClassifier = createOutboundDeliveryFailureClassifier();
				// Outbound email connector — registered ONLY when explicitly enabled
				// AND the vault is available (the transport mints a vault-signed
				// google-services approval token and never sees raw credentials). When
				// off, no email connector is registered, so an email outbound fails
				// closed at the executor registry. Delivery is at-most-once.
				const emailConnectors: EdgeChannelConnector[] = [];
				if (cfg.email.enabled && cfg.email.from && vaultAvailable) {
					const emailVaultClient = new VaultClient(
						vaultSocketPath ? { socketPath: vaultSocketPath } : undefined,
					);
					emailConnectors.push(
						createEmailConnector({
							transport: createGmailEmailTransport({
								issueApprovalToken: (tokenInput) =>
									generateApprovalToken(tokenInput, emailVaultClient),
								callProvider: proxyProviderRequest,
							}),
							from: cfg.email.from,
							defaultSubject: cfg.email.defaultSubject,
							...(cfg.email.messageIdDomain ? { messageIdDomain: cfg.email.messageIdDomain } : {}),
						}),
					);
					console.log("  Email delivery: enabled (gmail.send via google-services sidecar)");
				} else if (cfg.email.enabled) {
					console.log(
						"  Email delivery: DISABLED — enabled in config but vault unavailable or no from address (fail closed)",
					);
				}

				// Outbound channel connectors (Claude batch), each registered ONLY when
				// explicitly enabled AND the vault is available — every transport posts
				// through the relay credential proxy (port 8792), which injects the
				// vault credential for the platform host; connectors hold no credential.
				// Off/misconfigured channels are not registered and fail closed at the
				// registry. Delivery is at-most-once. social-gateway is intentionally NOT
				// registered for the private persona (private/public air-gap); dashboard
				// and api-server await their relay-internal sinks.
				const channelConnectors: EdgeChannelConnector[] = [];
				if (vaultAvailable) {
					const channelProxyPost = async (req: {
						host: string;
						path: string;
						method?: string;
						body?: string;
						headers?: Record<string, string>;
					}): Promise<{ status: number; json: unknown; text: string }> => {
						const res = await fetch(`http://127.0.0.1:8792/${req.host}${req.path}`, {
							method: req.method ?? "POST",
							...(req.body !== undefined ? { body: req.body } : {}),
							headers: req.headers ?? {},
						});
						const text = await res.text();
						let json: unknown = null;
						try {
							json = text ? JSON.parse(text) : null;
						} catch {
							json = null;
						}
						return { status: res.status, json, text };
					};
					const ch = cfg.channels;
					if (ch.slack?.enabled) {
						channelConnectors.push(
							createSlackConnector({ send: createSlackSender({ post: channelProxyPost }) }),
						);
						console.log("  Channel slack: enabled (vault credential proxy)");
					}
					if (ch.discord?.enabled) {
						channelConnectors.push(
							createDiscordConnector({
								send: createDiscordSender({
									post: channelProxyPost,
									...(ch.discord.credentialHost ? { host: ch.discord.credentialHost } : {}),
								}),
							}),
						);
						console.log("  Channel discord: enabled (vault credential proxy)");
					}
					if (ch.agentmail?.enabled && ch.agentmail.from) {
						channelConnectors.push(
							createAgentMailConnector({
								send: createAgentMailSender({
									post: channelProxyPost,
									host: ch.agentmail.credentialHost ?? "api.agentmail.to",
								}),
								from: ch.agentmail.from,
								defaultSubject: ch.agentmail.defaultSubject ?? "Message from your assistant",
							}),
						);
						console.log("  Channel agentmail: enabled (vault credential proxy)");
					}
					const webhookCfg = ch["custom-webhook"];
					if (webhookCfg?.enabled) {
						// Bind the configured addressRef to its endpoint (host + path +
						// QUERY preserved); any other addressRef fails closed. A missing
						// addressRef/endpoint or a URL with userinfo/fragment yields a null
						// resolver -> the channel is not registered (fail closed).
						const resolveTarget =
							webhookCfg.addressRef && webhookCfg.endpoint
								? buildCustomWebhookTargetResolver({
										addressRef: webhookCfg.addressRef,
										endpoint: webhookCfg.endpoint,
									})
								: null;
						if (resolveTarget) {
							channelConnectors.push(
								createCustomWebhookConnector({
									send: createCustomWebhookSender({ post: channelProxyPost, resolveTarget }),
								}),
							);
							console.log("  Channel custom-webhook: enabled (vault credential proxy)");
						} else {
							console.log(
								"  Channel custom-webhook: DISABLED — enabled but missing/invalid addressRef+endpoint (fail closed)",
							);
						}
					}
				}

				const liveMcpOutboundDeliveryDispatcher = createOutboundDeliveryDispatcher({
					registry: createDefaultEdgeOutboundExecutorRegistry({
						additionalConnectors: [...emailConnectors, ...channelConnectors],
					}),
					resolveConversation: async (prepared) => {
						const emergencyControl =
							await householdEmergencyControlPolicyStore?.resolveConversation(prepared);
						if (emergencyControl) return emergencyControl;
						const systemControl =
							await providerChallengeControlPolicyStore.resolveConversation(prepared);
						if (systemControl) return systemControl;
						const mediaControl =
							await mediaActionConfirmationControlPolicyStore?.resolveConversation(prepared);
						if (mediaControl) return mediaControl;
						const reminderControl =
							await reminderConfirmationControlPolicyStore.resolveConversation(prepared);
						if (reminderControl) return reminderControl;
						const inboundReply =
							await whatsAppInboundReplyPolicyStore.resolveConversation(prepared);
						if (inboundReply) return inboundReply;
						const record = liveMcpLedger.get(prepared.sideEffectLedgerRef);
						if (
							!record ||
							(record.kind !== "outbound" && record.kind !== "scheduled-outbound") ||
							record.edgePreparedRef !== prepared.outboundRef ||
							record.channel !== prepared.channel
						) {
							return null;
						}
						if (record.kind === "scheduled-outbound") {
							const conversations = liveMcpConversationStore
								.list({
									channel: "whatsapp",
									domain: "household",
									authorizationState: "authorized",
								})
								.filter(
									(conversation) =>
										conversation.conversationId === record.conversationRef &&
										conversation.profileId === record.profileId,
								);
							return conversations.length === 1
								? {
										conversationToken: conversations[0].token,
										threadMessageIds: conversations[0].threadMessageIds,
									}
								: null;
						}
						const conversation = liveMcpConversationStore.resolveAuthorized(record.conversationRef);
						return conversation
							? {
									conversationToken: conversation.token,
									threadMessageIds: conversation.threadMessageIds,
								}
							: null;
					},
					quarantineStore: liveMcpAttachmentQuarantineStore,
					onDelivered: async (_prepared, context, outcome) => {
						const threadMessageId = outcome.observedThreadMessageId ?? outcome.platformMessageId;
						if (threadMessageId) {
							liveMcpConversationStore.recordThreadMessageId(
								context.conversationToken,
								threadMessageId,
							);
						}
					},
					onDeliveredError: (_prepared, context, _outcome, error) => {
						logger.warn(
							{
								conversationToken: context.conversationToken,
								error: error instanceof Error ? error.message : String(error),
							},
							"failed to record Hermes outbound delivery thread id",
						);
					},
					onSendFailure: (prepared, failure) => {
						householdReminderFailureClassifier.record(prepared, failure);
						logger.warn(
							{
								channel: prepared.channel,
								outboundRef: prepared.outboundRef,
								code: failure.code,
								retryable: failure.retryable,
							},
							"Hermes outbound delivery failed",
						);
					},
				});
				const householdReminderPolicyRevalidator =
					createHouseholdReminderSystemOriginPolicyRevalidator({
						readFire: getHouseholdReminderFire,
						resolveContext: (authority) => resolveHouseholdReminderContext(authority, cfg),
						readKillSwitches: (authority) => readHouseholdReminderKillSwitches(authority, cfg),
						resolveDeliveryTarget: (context) =>
							resolveHouseholdReminderLiveDeliveryTarget({
								context,
								config: cfg,
								conversationStore: liveMcpConversationStore,
							}),
						renderReminderBody: (snapshot) => renderHouseholdReminderBody(snapshot.reminder),
					});
				const householdReminderSystemAuthorizer = liveMcpSideEffectApprovals
					? createHouseholdReminderSystemOriginAuthorizer({
							revalidate: householdReminderPolicyRevalidator,
							vaultClient: liveMcpSideEffectApprovals.vaultClient,
						})
					: undefined;
				const householdReminderLedgerExecution = createTelclaudeMcpLedgerExecuteDependencies({
					ledger: liveMcpLedger,
					outboundDeliveryDispatcher: liveMcpOutboundDeliveryDispatcher,
					...(householdReminderSystemAuthorizer
						? { scheduledOutboundAuthorizer: householdReminderSystemAuthorizer }
						: {}),
				});
				const householdReminderFireExecutor = createHouseholdReminderFireExecutor({
					prepare: createHouseholdReminderFirePreparation({
						config: cfg,
						conversationStore: liveMcpConversationStore,
						edgeRuntime: liveMcpEdgeRuntime,
						ledger: liveMcpLedger,
					}),
					execute: createHouseholdReminderScheduledExecution({
						execute: householdReminderLedgerExecution.scheduledOutboundExecute,
						failureClassifier: householdReminderFailureClassifier,
					}),
				});
				const providerChallengeControlSender = createProviderChallengeControlSender({
					config: cfg,
					conversationStore: liveMcpConversationStore,
					edgeRuntime: liveMcpEdgeRuntime,
					dispatch: liveMcpOutboundDeliveryDispatcher,
					policyStore: providerChallengeControlPolicyStore,
				});
				const householdEmergencyControlSender = householdEmergencyControlPolicyStore
					? createHouseholdEmergencyControlSender({
							config: cfg,
							conversationStore: liveMcpConversationStore,
							edgeRuntime: liveMcpEdgeRuntime,
							dispatch: liveMcpOutboundDeliveryDispatcher,
							policyStore: householdEmergencyControlPolicyStore,
						})
					: null;
				const householdEmergencyNotifier =
					householdEmergencyControlSender && householdEmergencyActivation.enabled
						? createHouseholdEmergencyNotifier({
								sendControl: householdEmergencyControlSender,
								sendAdminAlert,
								eligibleBindingIds: householdEmergencyActivation.eligibleBindingIds,
							})
						: null;
				const reminderConfirmationControlSender = createReminderConfirmationControlSender({
					config: cfg,
					conversationStore: liveMcpConversationStore,
					edgeRuntime: liveMcpEdgeRuntime,
					dispatch: liveMcpOutboundDeliveryDispatcher,
					policyStore: reminderConfirmationControlPolicyStore,
				});
				const mediaActionConfirmationControlSender =
					mediaActionConfirmationControlPolicyStore && mediaActionConfirmationStore
						? createMediaActionConfirmationControlSender({
								config: cfg,
								conversationStore: liveMcpConversationStore,
								edgeRuntime: liveMcpEdgeRuntime,
								dispatch: liveMcpOutboundDeliveryDispatcher,
								policyStore: mediaActionConfirmationControlPolicyStore,
							})
						: null;
				const mediaActionConfirmationDispatcher = mediaActionConfirmationStore
					? createMediaActionConfirmationDispatcher({
							conversationStore: liveMcpConversationStore,
							dispatch: dispatchWhatsAppInboundToHermes,
						})
					: null;
				let providerChallengeSidecar: ReturnType<
					typeof createConfiguredProviderChallengeSidecar
				> | null = null;
				const resolveProviderChallengeSidecar = () =>
					(providerChallengeSidecar ??= createConfiguredProviderChallengeSidecar());
				const providerChallengeInterceptor = createWhatsAppProviderChallengeInterceptor({
					respondToChallenge: async (input) => {
						return createWhatsAppProviderChallengeResponder(resolveProviderChallengeSidecar())(
							input,
						);
					},
					sendControl: providerChallengeControlSender,
				});
				const reminderConfirmationInterceptor = createWhatsAppReminderConfirmationInterceptor({
					config: cfg,
					sendControl: reminderConfirmationControlSender,
				});
				const mediaActionConfirmationInterceptor =
					mediaActionConfirmationStore &&
					mediaActionConfirmationDispatcher &&
					mediaActionConfirmationControlSender &&
					householdMediaActivation.enabled
						? createWhatsAppMediaActionConfirmationInterceptor({
								store: mediaActionConfirmationStore,
								dispatcher: mediaActionConfirmationDispatcher,
								sendControl: mediaActionConfirmationControlSender,
								config: cfg,
								eligibleBindingIds: householdMediaActivation.eligibleBindingIds,
								resolveProfile: (identity) => getOperatorProfile(identity.profileId, cfg),
							})
						: null;
				setConfiguredProviderLoginCoordinator(
					createProviderLoginCoordinator({
						config: cfg,
						conversationStore: liveMcpConversationStore,
						sidecar: {
							initiate: (input) => resolveProviderChallengeSidecar().initiate(input),
							respond: (input) => resolveProviderChallengeSidecar().respond(input),
						},
						sendControl: providerChallengeControlSender,
					}),
				);
				setDefaultWhatsAppInboundBridgeOptions({
					config: cfg,
					conversationStore: liveMcpConversationStore,
					quarantineStore: liveMcpAttachmentQuarantineStore,
					replySender: createWhatsAppInboundReplySender({
						edgeRuntime: liveMcpEdgeRuntime,
						dispatch: liveMcpOutboundDeliveryDispatcher,
						policyStore: whatsAppInboundReplyPolicyStore,
					}),
					providerChallengeInterceptor,
					reminderConfirmationInterceptor,
					...(householdEmergencyNotifier
						? { handleHouseholdEmergency: householdEmergencyNotifier }
						: {}),
					...(mediaActionConfirmationInterceptor ? { mediaActionConfirmationInterceptor } : {}),
				});
				schedulerHandles.push({
					stop: () => {
						setDefaultWhatsAppInboundBridgeOptions(null);
						setConfiguredProviderLoginCoordinator(null);
					},
				});
				startCapabilityServer();
				console.log("  Capabilities: enabled (relay broker)");
				const liveMcpHouseholdReplyBindingResolver =
					createWhatsAppHouseholdReplyBindingResolver(cfg);
				const liveMcpRuntime = await startTelclaudeLiveMcpRuntime({
					config: liveMcpRuntimeConfig,
					registry: hermesMcpAuthorityRegistry,
					ledger: liveMcpLedger,
					sideEffectApprovalTokenResolver:
						liveMcpSideEffectApprovals?.sideEffectApprovalTokenResolver,
					resolveAuthorizedOutboundConversation: (conversationRef, nowMs) =>
						liveMcpConversationStore.resolveAuthorized(conversationRef, nowMs),
					resolveAuthorizedInboundTurn: (request) => {
						const turn = request.expectedConversationRef
							? liveMcpConversationStore.resolveAuthorizedInboundTurn(
									request.turnConversationRef,
									request.expectedConversationRef,
									request.nowMs,
								)
							: liveMcpConversationStore.resolveInboundTurn(
									request.turnConversationRef,
									request.nowMs,
								);
						if (!turn) return null;
						if (
							!liveMcpConversationStore.resolveAuthorized(turn.conversationToken, request.nowMs)
						) {
							return null;
						}
						if (
							turn.senderActorId !== request.actorId ||
							turn.profileId !== request.profileId ||
							turn.mcpDomain !== request.domain ||
							(request.channel && turn.channel !== request.channel) ||
							(request.conversationId && turn.conversationId !== request.conversationId)
						) {
							return null;
						}
						return turn;
					},
					resolveHouseholdReplyBinding: liveMcpHouseholdReplyBindingResolver,
					outboundDeliveryDispatcher: liveMcpOutboundDeliveryDispatcher,
					providerApprovalTokenIssuer: liveMcpSideEffectApprovals?.providerApprovalTokenIssuer,
					isTurnBlocked: (turnConversationRef, nowMs) =>
						providerChallengeTurnControl.isBlocked(turnConversationRef, nowMs),
					...(liveMcpBrowserWriteCommitter
						? { browserWriteCommitter: liveMcpBrowserWriteCommitter }
						: {}),
					...(liveMcpBrowserActSurface
						? {
								browserWriteSessionValidator: ({ record }) =>
									liveMcpBrowserActSurface.validatePreparedSession({
										actor: record.actorId,
										profileId: record.profileId,
										authorityDomain: record.authorityDomain,
										sessionRef: record.sessionRef,
										host: record.host,
										originScope: record.originScope,
										browserCredentialRef: record.browserCredentialRef,
										browserCredentialCreatedAt: record.browserCredentialCreatedAt,
									}),
							}
						: {}),
					createRelayClients: ({ ledger }) => {
						return createTelclaudeLiveMcpRelayClients({
							ledger,
							conversationStore: liveMcpConversationStore,
							resolveHouseholdReplyBinding: liveMcpHouseholdReplyBindingResolver,
							edgeRuntime: liveMcpEdgeRuntime,
							browser: liveMcpBrowseExecutor,
							...(liveMcpBrowserActSurface ? { browserAct: liveMcpBrowserActSurface } : {}),
							resolveOutboundMediaRefs: createStoredAttachmentOutboundMediaResolver({
								edgeRuntime: liveMcpEdgeRuntime,
								quarantineStore: liveMcpAttachmentQuarantineStore,
							}),
							providerWriteApproverActorId: liveMcpProviderWriteApproverActorId,
							outboundApproverActorId: liveMcpOutboundApproverActorId,
							...(liveMcpBrowserWriteApproverActorId
								? { browserWriteApproverActorId: liveMcpBrowserWriteApproverActorId }
								: {}),
							requestSideEffectApproval: liveMcpSideEffectApprovals
								? (record) =>
										requestTelclaudeLiveMcpSideEffectApproval(
											liveMcpSideEffectApprovals.controller,
											record,
											sendConfiguredSideEffectApprovalNotificationCard,
										)
								: undefined,
							...(mediaActionConfirmationStore &&
							mediaActionConfirmationControlSender &&
							householdMediaActivation.enabled
								? {
										mediaActionConfirmationGate: mediaActionConfirmationStore,
										requestMediaActionConfirmation: async (confirmation) => {
											if (
												!householdMediaActivation.eligibleBindingIds.has(confirmation.bindingId)
											) {
												throw new Error("media confirmation binding is not eligible");
											}
											const binding = resolveWhatsAppHouseholdBindingById(
												confirmation.bindingId,
												cfg,
											);
											if (!binding) throw new Error("media confirmation binding is unavailable");
											await mediaActionConfirmationControlSender({
												templateId: "choice_required",
												body: mediaActionConfirmationCopy(
													"choice_required",
													binding.addresseeGender,
												),
												bindingId: binding.bindingId,
												deliveryRef: `${confirmation.confirmationId}:choice_required`,
											});
										},
									}
								: {}),
						});
					},
					admin: createTelclaudeLiveMcpProbeAdminStarter(liveMcpAdminConfig),
				});
				if (liveMcpRuntime.enabled && liveMcpRuntime.endpoint) {
					if (liveMcpSideEffectApprovals && liveMcpRuntime.executeApprovedProviderWrite) {
						setTelclaudeLiveMcpSideEffectApprovalBinding({
							ledger: liveMcpLedger,
							controller: liveMcpSideEffectApprovals.controller,
							executeApprovedProviderWrite: liveMcpRuntime.executeApprovedProviderWrite,
						});
					}
					setHermesPrivateRuntimeMcpAuthorityActivation({
						activate: (input) => liveMcpRuntime.activateRuntimeAuthority(input),
						revoke: (id, reason, nowMs) => liveMcpRuntime.revokeRuntimeAuthority(id, reason, nowMs),
					});
					schedulerHandles.push({
						stop: async () => {
							try {
								await liveMcpRuntime.stop();
							} finally {
								setHermesPrivateRuntimeMcpAuthorityActivation(null);
								liveMcpSideEffectApprovals?.close();
							}
						},
					});
					console.log(`  Hermes live MCP: enabled (${liveMcpRuntime.endpoint.url})`);
					console.log(
						`  Hermes provider write approver: ${
							liveMcpProviderWriteApproverActorId
								? "configured"
								: "not configured (provider writes fail closed)"
						}`,
					);
					console.log(
						`  Hermes outbound approver: ${
							liveMcpOutboundApproverActorId
								? "configured"
								: "not configured (outbound sends fail closed)"
						}`,
					);
					if (liveMcpAdminConfig.enabled) {
						console.log(`  Hermes live MCP admin: enabled (${liveMcpAdminConfig.socketPath})`);
					}
					console.log(
						`  Hermes side-effect approvals: ${
							liveMcpSideEffectApprovals
								? "enabled (vault-backed)"
								: "disabled (vault daemon not running)"
						}`,
					);
				} else {
					setHermesPrivateRuntimeMcpAuthorityActivation(null);
					console.log("  Hermes live MCP: disabled");
				}

				// Initialize activity log table for cross-persona queries
				ensureActivityLogTable();

				const cronEnabled = cfg.cron.enabled !== false;
				syncHouseholdMetricsDigestCron({
					enabled: cfg.householdMetrics.enabled && cfg.householdMetrics.dailyDigest.enabled,
					atHour: cfg.householdMetrics.dailyDigest.atHour,
				});
				const householdMetricsDigestExecutor = createHouseholdMetricsDigestExecutor({
					sendAdminAlert,
				});
				let cronCoverage = {
					allSocial: false,
					socialServiceIds: [] as string[],
					hasPrivateHeartbeat: false,
				};
				if (cronEnabled) {
					const scheduler = startCronScheduler({
						pollIntervalMs: cfg.cron.pollIntervalSeconds * 1000,
						timeoutMs: cfg.cron.timeoutSeconds * 1000,
						executor: (job, signal) =>
							executeCronAction(job, cfg, signal, {
								executeHouseholdReminder: householdReminderFireExecutor,
								executeHouseholdMetricsDigest: householdMetricsDigestExecutor,
							}),
						notifyFailure: (job, reason) => sendCronFailureAlert(job, reason, cfg),
					});
					schedulerHandles.push(scheduler);

					const summary = getCronStatusSummary();
					cronCoverage = getCronCoverage();
					console.log(
						`  Cron scheduler: enabled (${summary.enabledJobs}/${summary.totalJobs} jobs, poll ${cfg.cron.pollIntervalSeconds}s)`,
					);
				} else {
					resetRunningCronJobs();
					console.log("  Cron scheduler: disabled in config");
				}

				if (cfg.webhooks.enabled) {
					const webhookServer = await startWebhookServer({ config: cfg.webhooks });
					schedulerHandles.push({
						stop: () => webhookServer.close(),
					});
					console.log(
						`  Webhook receiver: enabled (http://${webhookServer.host}:${webhookServer.port})`,
					);
				} else {
					console.log("  Webhook receiver: disabled in config");
				}

				const enabledServices = getEnabledSocialServices(cfg);
				if (enabledServices.length > 0) {
					for (const svc of enabledServices) {
						if (!isAutomaticHeartbeatEnabled(svc)) {
							console.log(`  Social service ${svc.id}: enabled (automatic heartbeat disabled)`);
							continue;
						}

						const coveredByCron =
							cronEnabled &&
							(cronCoverage.allSocial || cronCoverage.socialServiceIds.includes(svc.id));
						if (coveredByCron) {
							console.log(`  Social service ${svc.id}: cron-managed (interval heartbeat disabled)`);
							continue;
						}

						const intervalHours = svc.heartbeatIntervalHours ?? 4;
						const intervalMs = intervalHours * 60 * 60 * 1000;
						const scheduler = startSocialScheduler({
							serviceId: svc.id,
							intervalMs,
							onHeartbeat: async () => {
								const client = await createSocialClient(svc);
								if (!client) {
									logger.warn({ serviceId: svc.id }, "social client not configured");
									return;
								}
								const result = await handleSocialHeartbeat(svc.id, client, svc);
								if (!result.ok) {
									logger.warn(
										{ message: result.message, serviceId: svc.id },
										"social heartbeat reported errors",
									);
								}
							},
						});
						schedulerHandles.push(scheduler);
						console.log(`  Social service ${svc.id}: enabled (heartbeat every ${intervalHours}h)`);
					}
				} else {
					console.log("  Social services: none enabled");
				}

				// Private heartbeat scheduler (autonomous tasks for telegram persona)
				if (cfg.telegram?.heartbeat?.enabled) {
					if (cronEnabled && cronCoverage.hasPrivateHeartbeat) {
						console.log("  Private heartbeat: cron-managed (interval heartbeat disabled)");
					} else {
						const privateIntervalHours = cfg.telegram.heartbeat.intervalHours ?? 6;
						const privateIntervalMs = privateIntervalHours * 60 * 60 * 1000;
						const privateScheduler = startSocialScheduler({
							serviceId: "telegram-private",
							intervalMs: privateIntervalMs,
							onHeartbeat: async () => {
								const result = await handlePrivateHeartbeat(cfg);
								if (result.acted) {
									logger.info(
										{ summary: result.summary },
										"private heartbeat completed with activity",
									);
								}
							},
						});
						schedulerHandles.push(privateScheduler);
						console.log(`  Private heartbeat: enabled (every ${privateIntervalHours}h)`);
					}
				}

				// Detect sandbox mode and verify host isolation posture
				const sandboxMode = getSandboxMode();
				if (sandboxMode === "docker") {
					console.log("Sandbox: Docker mode (container provides isolation)");
					// SECURITY: Docker mode REQUIRES firewall for network isolation
					if (process.env.TELCLAUDE_FIREWALL !== "1") {
						if (process.env.TELCLAUDE_ACCEPT_NO_FIREWALL === "1") {
							console.warn("  ⚠️  TELCLAUDE_FIREWALL not enabled - network isolation is OFF");
							console.warn("     Running anyway due to TELCLAUDE_ACCEPT_NO_FIREWALL=1");
							console.warn("     THIS IS A SECURITY RISK - use only for testing");
							// AUDIT: Log the security bypass
							logger.warn(
								{ bypass: "TELCLAUDE_ACCEPT_NO_FIREWALL" },
								"SECURITY BYPASS: Running Docker mode without network firewall",
							);
						} else {
							console.error("\n❌ SECURITY ERROR: Docker mode requires network firewall.\n");
							console.error("In Docker mode, container isolation is the active boundary.");
							console.error("Without TELCLAUDE_FIREWALL=1, container egress is not isolated");
							console.error("and can reach arbitrary endpoints (including cloud metadata).\n");
							console.error("To fix:");
							console.error("  - Set TELCLAUDE_FIREWALL=1 in your docker/.env file");
							console.error("  - Ensure init-firewall.sh runs (requires NET_ADMIN capability)\n");
							console.error("To bypass (TESTING ONLY - NOT FOR PRODUCTION):");
							console.error("  - Set TELCLAUDE_ACCEPT_NO_FIREWALL=1\n");
							process.exit(1);
						}
					} else {
						// TELCLAUDE_FIREWALL=1 - verify firewall is actually applied via sentinel file
						const sentinelPath = "/run/telclaude/firewall-active";
						if (!fsSync.existsSync(sentinelPath)) {
							console.error("\n❌ SECURITY ERROR: Firewall enabled but not verified.\n");
							console.error(
								"TELCLAUDE_FIREWALL=1 is set, but the firewall sentinel file is missing.",
							);
							console.error(`Expected: ${sentinelPath}\n`);
							console.error("This means init-firewall.sh failed or didn't run.");
							console.error("Possible causes:");
							console.error("  - Container missing --cap-add=NET_ADMIN capability");
							console.error("  - iptables not available in container");
							console.error("  - init-firewall.sh not executed at container start\n");
							console.error("To fix:");
							console.error("  - Ensure docker-compose.yml has cap_add: [NET_ADMIN]");
							console.error("  - Check container logs for firewall setup errors\n");
							process.exit(1);
						}
						console.log("  Firewall: verified (sentinel file present)");
					}
				} else {
					console.log("Sandbox: Native relay process; LLM/persona runtime is contained Hermes");
				}

				// Network policy - default is strict allowlist
				const netSummary = getNetworkIsolationSummary(
					{ ...DEFAULT_NETWORK_CONFIG, allowedDomains },
					allowedDomainNames,
				);
				if (netSummary.isPermissive) {
					console.log("Network: OPEN (wildcard egress; metadata endpoints still blocked)");
				} else {
					console.log(`Network: RESTRICTED (${netSummary.allowedDomains} domains allowed)`);
				}
				if (additionalDomains.length > 0) {
					console.log(`  Additional domains: ${additionalDomains.length}`);
				}
				if (process.env.TELCLAUDE_NETWORK_MODE) {
					console.log(
						`  Network mode override: TELCLAUDE_NETWORK_MODE=${process.env.TELCLAUDE_NETWORK_MODE}`,
					);
				}

				// External providers: verify health first, then update skills
				const providers = cfg.providers ?? [];
				if (providers.length > 0) {
					console.log(`Providers: ${providers.length} configured`);

					const results = await Promise.all(
						providers.map((provider) => checkProviderHealth(provider.id, provider.baseUrl)),
					);

					logProviderHealthResults(results);
					handleProviderStartupHealth(results);

					// Refresh what is available; failed providers keep the last good cached schema.
					await refreshExternalProviderSkill(providers);
				}

				// Check TOTP daemon availability
				const totpAvailable = await isTOTPDaemonAvailable();
				if (totpAvailable) {
					console.log("TOTP daemon: connected");
				} else {
					console.log("TOTP daemon: not running (2FA will be unavailable)");
					console.log("  Start with: telclaude maintenance totp-daemon");
				}

				// Check skills availability via the canonical doctor helper.
				// This covers project-local, CLAUDE_CONFIG_DIR, and bundled roots,
				// and treats symlinked skill directories as real skills
				// (required for Docker profiles that symlink individual skills).
				const skillList = findInstalledSkills().map((s) => s.name);

				if (skillList.length > 0) {
					console.log(`Skills: ${skillList.length} available (${skillList.join(", ")})`);
				} else {
					console.log("Skills: none found");
					console.log("  Skills like image-generator won't be available");
				}

				if (cfg.telegram?.allowedChats?.length) {
					console.log(`Allowed chats: ${cfg.telegram.allowedChats.join(", ")}`);
				} else {
					console.log(
						`Warning: No allowed chats configured - bot will DENY all chats (fail-closed). Add chat IDs to ${CONFIG_DIR}/telclaude.json to permit access.`,
					);
				}

				// Set up graceful shutdown
				const abortController = new AbortController();

				const shutdown = async () => {
					console.log("\nShutting down...");
					hermesTurnQueue.close();
					abortController.abort();

					for (const scheduler of schedulerHandles) {
						await scheduler.stop();
					}
					if (schedulerHandles.length > 0) {
						logger.info({ count: schedulerHandles.length }, "schedulers stopped");
					}
				};

				process.on("SIGINT", () => void shutdown());
				process.on("SIGTERM", () => void shutdown());

				if (opts.probeNoTelegram) {
					console.warn("  Hermes live-probe: Telegram connection skipped (--probe-no-telegram).");
					console.warn("  This is local dry-run evidence only, not Telegram cutover proof.");
					bufferStartupReady({
						label: "relay-probe-no-telegram",
						version: getServiceVersion(),
						revision: getServiceRevision(),
					});
					await new Promise<void>((resolve) => {
						if (abortController.signal.aborted) {
							resolve();
							return;
						}
						abortController.signal.addEventListener("abort", () => resolve(), { once: true });
					});
					return;
				}

				await monitorTelegramProvider(
					buildRelayTelegramMonitorOptions({
						verbose,
						abortSignal: abortController.signal,
						securityProfile: effectiveProfile,
						dryRun: opts.dryRun ?? false,
						onReady: () => {
							bufferStartupReady({
								label: "relay",
								version: getServiceVersion(),
								revision: getServiceRevision(),
							});
							logger.info("relay ready — buffered startup notification");
						},
						mcpConversationStore: liveMcpConversationStore,
					}),
				);

				// Final cleanup after monitor exits
				for (const scheduler of schedulerHandles) {
					await scheduler.stop();
				}
				console.log("Relay stopped.");
			} catch (err) {
				logger.error({ error: String(err) }, "relay command failed");
				console.error(`Error: ${err}`);
				process.exit(1);
			}
		});
}

function createLiveMcpSideEffectApprovalKit(vaultSocketPath: string | undefined) {
	const vaultClient = new VaultClient(
		vaultSocketPath ? { socketPath: vaultSocketPath } : undefined,
	);
	const jtiStore = new TelclaudeMcpSideEffectJtiStore(
		path.join(CONFIG_DIR, "hermes", "mcp-side-effect-approval-jti"),
	);
	const controller = createSideEffectHumanApprovalController({
		autoGrant: { enabled: true },
		mintApprovalToken: ({ binding, jti, ttlMs, nowMs }) =>
			generateTelclaudeMcpSideEffectApprovalToken(binding, vaultClient, {
				jti,
				ttlSeconds: Math.max(1, Math.ceil(ttlMs / 1_000)),
				nowSeconds: () => Math.floor(nowMs / 1_000),
			}),
	});
	const sideEffectApprovalTokenResolver: TelclaudeMcpSideEffectApprovalTokenResolver = ({
		actionRef,
		record,
	}) => controller.takeServerSideApproval({ actionRef, record });

	return {
		controller,
		vaultClient,
		verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
			vaultClient,
			jtiStore,
		}),
		sideEffectApprovalTokenResolver,
		providerApprovalTokenIssuer: createLiveMcpProviderSidecarApprovalTokenIssuer(vaultClient),
		close() {
			setTelclaudeLiveMcpSideEffectApprovalBinding(null);
			jtiStore.close();
		},
	};
}

export function createLiveMcpProviderSidecarApprovalTokenIssuer(
	vaultClient: ProviderSidecarApprovalTokenSigner,
) {
	return createProviderSidecarApprovalTokenIssuer({
		vaultClient,
		subjectUserId: process.env.GOOGLE_USER_EMAIL,
	});
}

async function denyRelayLiveMcpApproval() {
	return {
		ok: false as const,
		code: "approval_required",
		reason: "live MCP side-effect approvals are disabled",
	};
}
