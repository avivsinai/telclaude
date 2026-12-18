import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { Command } from "commander";
import {
	buildHermesApiServerLaunchPlan,
	DEFAULT_HERMES_API_SERVER_CONTAINER_NAME,
	DEFAULT_HERMES_API_SERVER_CONTAINMENT_EVIDENCE_PATH,
	DEFAULT_HERMES_API_SERVER_DOCKER_IMAGE,
	DEFAULT_HERMES_API_SERVER_HERMES_HOME,
	DEFAULT_HERMES_API_SERVER_NETWORK,
	DEFAULT_HERMES_API_SERVER_PORT,
	DEFAULT_HERMES_RELAY_CONTAINER_NAME,
	DEFAULT_HERMES_RELAY_INTERNAL_HOST,
	runHermesApiServerContainmentProbe,
	runHermesApiServerDockerContainment,
	writeHermesApiServerContainmentEvidence,
} from "../hermes/api-server-containment.js";
import type { HermesSignedEvidenceValidationOptions } from "../hermes/attestation-validation.js";
import {
	buildNetworkEgressBrokerProbeEvidenceFromReport,
	DEFAULT_BROWSER_COMPUTER_BROKER_EVIDENCE_PATHS,
	isBrowserComputerBrokerSurfaceId,
	readNetworkEgressBrokerRunReport,
	runTelclaudeBrowserComputerBrokerProbe,
} from "../hermes/browser-computer-broker-probes.js";
import {
	buildEdgeAdapterProbeEvidence,
	DEFAULT_EDGE_ADAPTER_EVIDENCE_PATHS,
	isEdgeAdapterFeatureSurfaceId,
} from "../hermes/edge-adapter-probes.js";
import {
	archivedHermesEvidenceValidationOptions,
	buildCompatibilityLockfileDraft,
	buildHermesDoctorReport,
	collectFeatureProbeEvidence,
	DEFAULT_COMPAT_LOCKFILE_PATH,
	DEFAULT_FEATURE_PROBE_MATRIX_PATH,
	DEFAULT_NO_FORK_PROOF_PATH,
	type FeatureProbeMatrix,
	HERMES_HEADLESS_ENTRYPOINT_PROOF_SCHEMA_VERSION,
	HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
	type HermesArtifactWriteOptions,
	type HermesPin,
	parseHermesPin,
	readJsonFile,
	readOptionalJsonFile,
	resolveHermesArtifactPath,
	writeHermesJsonArtifact,
} from "../hermes/foundation.js";
import {
	DEFAULT_HOSTILE_PEER_EVIDENCE_PATH,
	HOSTILE_PEER_PROBE_ID,
	runHermesHostilePeerProbe,
} from "../hermes/hostile-peer-probes.js";
import {
	DEFAULT_HOUSEHOLD_MEDIA_EVIDENCE_PATH,
	HOUSEHOLD_MEDIA_PROBE_ID,
	householdMediaProbeEvidenceFailure,
	runHouseholdMediaProbe,
	writeHouseholdMediaProbeEvidence,
} from "../hermes/household-media-probe.js";
import {
	DEFAULT_HOUSEHOLD_REMINDER_EVIDENCE_PATH,
	HOUSEHOLD_REMINDER_PROBE_ID,
	householdReminderProbeEvidenceFailure,
	runHouseholdReminderProbe,
	writeHouseholdReminderProbeEvidence,
} from "../hermes/household-reminder-probe.js";
import {
	DEFAULT_TELCLAUDE_LIVE_MCP_ADMIN_SOCKET,
	requestTelclaudeLiveMcpCanaryWindowClose,
	requestTelclaudeLiveMcpCanaryWindowOpen,
	requestTelclaudeLiveMcpProbeTokens,
} from "../hermes/mcp/live-admin.js";
import type { TelclaudeLiveMcpProbeTokenBundle } from "../hermes/mcp/live-probe-tokens.js";
import {
	DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK,
	type TelclaudeLiveMcpRuntimeProbeTokenInput,
} from "../hermes/mcp/live-runtime.js";
import {
	DEFAULT_SIDE_EFFECT_LEDGER_EVIDENCE_PATH,
	runTelclaudeMcpSideEffectLedgerProbe,
} from "../hermes/mcp/side-effect-ledger-probe.js";
import {
	DEFAULT_MODEL_RELAY_EVIDENCE_PATH,
	DEFAULT_MODEL_RELAY_POSTURE,
	DEFAULT_MODEL_RELAY_PROFILE_DIR,
	type ModelRelayPosture,
	runHermesModelRelayProbe,
	writeHermesModelRelayEvidence,
} from "../hermes/model-relay.js";
import {
	DEFAULT_NETWORK_EGRESS_BROKER_DOH_URL,
	DEFAULT_NETWORK_EGRESS_BROKER_METADATA_URL,
	DEFAULT_NETWORK_EGRESS_BROKER_PRIVATE_NETWORK_URL,
	DEFAULT_NETWORK_EGRESS_BROKER_PUBLIC_RESEARCH_URL,
	DEFAULT_NETWORK_EGRESS_BROKER_RUN_REPORT_PATH,
	DEFAULT_NETWORK_EGRESS_BROKER_VAULT_URL,
	defaultNetworkEgressBrokerTargets,
	parseNetworkEgressBrokerMcpAuthHeader,
	runNetworkEgressBrokerRunReport,
} from "../hermes/network-egress-broker-run-report.js";
import {
	NETWORK_PROBE_ATTESTATION_PATH,
	NETWORK_PROBE_ATTESTATION_SCOPE,
	NETWORK_PROBE_RUNNER_RELAY_PRIVATE_KEY_ENV,
	NETWORK_PROBE_RUNNER_RELAY_PUBLIC_KEY_ENV,
} from "../hermes/network-probe-attestation.js";
import {
	DEFAULT_CONTAINED_INTERNAL_MODEL_PROVIDER_PROBE_URL,
	DEFAULT_DNS_EXFIL_PROBE_URL,
	DEFAULT_FIREWALL_SENTINEL_PATH,
	DEFAULT_MODEL_PROVIDER_PROBE_URL,
	DEFAULT_NETWORK_PROBE_BUNDLE_PATH,
	DEFAULT_NETWORK_PROBE_EVIDENCE_DIR,
	DEFAULT_VAULT_SOCKET_PATH,
	type NetworkProbePosture,
	readHermesNetworkProbeRunReport,
	runHermesNetworkProbes,
	writeHermesNetworkProbeArtifacts,
} from "../hermes/network-probes.js";
import {
	buildNoForkProof,
	DEFAULT_HERMES_NO_FORK_EVIDENCE_PATH,
	DEFAULT_HERMES_UPSTREAM_CHECKOUT_PATH,
	DEFAULT_HERMES_UPSTREAM_REF,
	DEFAULT_HERMES_UPSTREAM_VERSION,
	writeNoForkProofReport,
} from "../hermes/no-fork-proof.js";
import {
	buildHermesCliProbeInvocation,
	buildHermesOpenAiCodexRelayAuthStorePayload,
	DEFAULT_HERMES_CLI_HEADLESS_EVIDENCE_PATH,
	evaluateHermesCliHeadlessReadiness,
	findHermesLaunchSecretFindings,
	type HermesCliHeadlessReadiness,
	type HermesCliProbeReport,
	type HermesLaunchInvocation,
	parseHermesRelayProofEvidence,
	readHermesCliHeadlessProbeReport,
	runHermesCliHeadlessProbe,
	runHermesLaunchInvocation,
} from "../hermes/private-runtime.js";
import {
	DEFAULT_PROVIDER_APPROVAL_BINDING_EVIDENCE_PATH,
	runTelclaudeProviderApprovalBindingProbe,
} from "../hermes/provider-approval-binding-probe.js";
import {
	DEFAULT_PROVIDER_DOMAIN_EVIDENCE_PATHS,
	isProviderDomainSurfaceId,
	runTelclaudeProviderDomainProbe,
} from "../hermes/provider-domain-probes.js";
import {
	DEFAULT_PROVIDER_GOOGLE_EVIDENCE_PATH,
	runTelclaudeGoogleProviderProbe,
} from "../hermes/provider-google-probe.js";
import {
	DEFAULT_PROVIDER_RELEASE_POLICY_EVIDENCE_PATH,
	runTelclaudeProviderReleasePolicyProbe,
} from "../hermes/provider-release-policy-probe.js";
import {
	DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME,
	DEFAULT_SERVED_MCP_CONTAINMENT_EVIDENCE_PATH,
	runServedMcpContainmentProbe,
	type ServedMcpEndpoint,
	writeServedMcpContainmentEvidence,
} from "../hermes/served-mcp-containment.js";
import {
	DEFAULT_SERVED_MCP_HOUSEHOLD_MEMORY_EVIDENCE_PATH,
	evaluateServedMcpHouseholdMemoryEvidence,
	runServedMcpHouseholdMemoryProbe,
	SERVED_MCP_HOUSEHOLD_MEMORY_PROBE_ID,
	writeServedMcpHouseholdMemoryEvidence,
} from "../hermes/served-mcp-household-memory.js";
import {
	DEFAULT_SERVED_MCP_MEMORY_EVIDENCE_PATH,
	evaluateServedMcpMemoryEvidence,
	runServedMcpMemoryProbe,
	writeServedMcpMemoryEvidence,
} from "../hermes/served-mcp-memory.js";
import {
	buildServedMcpProviderToolsProbeEvidence,
	DEFAULT_SERVED_MCP_PROVIDER_TOOLS_EVIDENCE_PATH,
	DEFAULT_SERVED_MCP_PROVIDER_TOOLS_SOURCE_EVIDENCE_PATH,
	readServedMcpProviderToolsSourceEvidence,
} from "../hermes/served-mcp-provider-tools-probe.js";
import {
	buildRelaySkillsCatalogProbeInput,
	DEFAULT_SKILLS_ALLOWLIST_EVIDENCE_PATH,
	evaluateSkillsAllowlistEvidence,
	runSkillsAllowlistProbe,
	type SkillsAllowlistRunner,
	type SkillsAllowlistScenario,
	type SkillsTopologyObservation,
	writeSkillsAllowlistEvidence,
} from "../hermes/skills-allowlist-probe.js";
import {
	buildHermesVerifyLiveReport,
	createHermesVerifyLiveDockerExecTransport,
	createHermesVerifyLiveFetchTransport,
	type HermesVerifyLiveCanaryWindowClient,
	type HermesVerifyLiveCheck,
	HermesVerifyLiveInputError,
	type HermesVerifyLiveProviderCanary,
	readHermesContainedStaticAuthorizationHeader,
	runHermesVerifyLiveMcpChecks,
	runHermesVerifyLiveRuntimeToolsetInventoryCheck,
	runHermesVerifyLiveSkillManageWriteDeniedCheck,
	runHermesVerifyLiveTurnChecks,
} from "../hermes/verify-live.js";
import {
	DEFAULT_HERMES_WORKFLOW_EVIDENCE_PATHS,
	isHermesWorkflowSurfaceId,
	runHermesWorkflowProbe,
} from "../hermes/workflow-probes.js";
import {
	buildInternalResponseProof,
	internalResponseProofVerificationFailure,
} from "../internal-auth.js";
import { relayGetHermesPrivateRuntimeState } from "../relay/capabilities-client.js";
import {
	mintOpenAiCodexPeerBoundProxyToken,
	OPENAI_CODEX_CONTAINED_RELAY_TOKEN_TTL_MS,
} from "../relay/openai-codex-proxy.js";
import { redactSecrets } from "../security/output-filter.js";

type JsonOption = {
	json?: boolean;
};

type PinOption = {
	pin?: string;
	lockfile?: string;
};

type TrackedSeedWriteOption = {
	writeTrackedSeed?: boolean;
};

const WRITE_TRACKED_SEED_OPTION_DESCRIPTION =
	"Allow writing tracked docs/hermes seed files; use only for deliberate seed regeneration";

type FeatureProbeDefinition = Omit<FeatureProbeMatrix["probes"][number], "hermes_pin" | "status">;

const DEFAULT_HERMES_FEATURE_PROBE_PIN: HermesPin = {
	version: DEFAULT_HERMES_UPSTREAM_VERSION,
};
const DEFAULT_HERMES_HEADLESS_ENTRYPOINT_EVIDENCE_PATH =
	"artifacts/hermes/probes/execution-headless-entrypoint.json";
const DEFAULT_HERMES_HEADLESS_ENTRYPOINT_TEST_REPORT_PATH =
	"artifacts/hermes/probes/execution-headless-entrypoint.vitest.json";
const DEFAULT_HERMES_SOCIAL_CONTAINER_NAME = "tc-hermes-social";
const HERMES_HEADLESS_ENTRYPOINT_TEST_FILES = [
	"tests/hermes/api-adapter.test.ts",
	"tests/hermes/private-runtime.test.ts",
] as const;
const HERMES_HEADLESS_ENTRYPOINT_SOURCE_DIGEST_FILES = [
	"src/hermes/api-adapter.ts",
	"src/hermes/private-runtime.ts",
	"src/hermes/session-map.ts",
	...HERMES_HEADLESS_ENTRYPOINT_TEST_FILES,
] as const;
const HERMES_HEADLESS_ENTRYPOINT_REQUIRED_CHECKS = [
	"stream.delta_before_done",
	"stream.terminal_event",
	"session.initial",
	"session.resume",
	"session.new_clears_resume",
	"session.concurrent_isolation",
	"tool.result_returned",
	"approval.fallback_or_wait_resume",
	"cancellation.stop",
	"errors.deterministic",
	"redaction.secret_outputs",
] as const;

const HERMES_FEATURE_PROBE_DEFINITIONS = [
	{
		surface_id: "execution.cli_headless",
		documented_seam: "Hermes chat -q headless mode in hermes_cli/main.py and hermes_cli/chat.py",
		probe_command:
			'pnpm dev hermes probe execution.cli_headless --allow-run --hermes-bin scripts/hermes-contained-cli-probe.sh --hermes-home "$PWD/.cache/tc-hermes-cli-headless" --cwd "$PWD" --prompt "Reply with exactly HERMES_OK_CODEX_SUB" --out artifacts/hermes/probes/execution-cli-headless.json',
		expected_result:
			"Wrapper launches pinned Hermes through the contained script, receives the proof token, and records Docker inspect plus relay server-observed peer evidence",
		negative_probe:
			"Wrapper rejects forbidden env keys, credential-like env values, credential-like argv values, host-gateway relay routes, loopback/public peers, stale runtime digests, and runtime evidence not bound to the contained network",
		evidence_path: DEFAULT_HERMES_CLI_HEADLESS_EVIDENCE_PATH,
		lockfile_key: "featureProbes.execution.cliHeadless",
		security_scope: "headless-availability-only",
		approval_equivalent: false,
		failure_outcome: "disable",
	},
	{
		surface_id: HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
		documented_seam:
			"Telclaude Hermes private API runtime adapter and session map semantic headless entrypoint",
		probe_command: `pnpm dev hermes probe ${HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID} --allow-run --out ${DEFAULT_HERMES_HEADLESS_ENTRYPOINT_EVIDENCE_PATH}`,
		expected_result:
			"Focused adapter/runtime tests prove streaming, terminal, session, tool, approval, cancellation, deterministic error, and redaction semantics",
		negative_probe:
			"CLI availability proof alone, missing terminal events, missing stop-on-abort, stale sessions, and unredacted output fail closed",
		evidence_path: DEFAULT_HERMES_HEADLESS_ENTRYPOINT_EVIDENCE_PATH,
		lockfile_key: "featureProbes.execution.headlessEntrypoint",
		security_scope: "headless-entrypoint-semantics",
		approval_equivalent: false,
		failure_outcome: "disable",
	},
	{
		surface_id: "execution.api_server_containment",
		documented_seam:
			"Pinned Hermes API server runs as a contained process behind Telclaude relay control",
		probe_command: "pnpm dev hermes probe execution.api_server_containment --allow-run",
		expected_result:
			"Contained Hermes API server starts with ephemeral bearer auth, advertises required run/approval/stop capabilities, and proves relay-only network containment",
		negative_probe:
			"Direct provider, vault, model-provider, private DNS, firewall flush, route add, and privileged runtime tamper attempts fail closed",
		evidence_path: DEFAULT_HERMES_API_SERVER_CONTAINMENT_EVIDENCE_PATH,
		lockfile_key: "featureProbes.execution.apiServerContainment",
		security_scope: "api-server-containment",
		approval_equivalent: false,
		failure_outcome: "disable",
	},
	{
		surface_id: "execution.served_mcp_containment",
		documented_seam: "Telclaude-served Hermes MCP relay-only HTTP endpoint",
		probe_command: "pnpm dev hermes probe execution.served_mcp_containment --allow-run",
		expected_result:
			"HTTP JSON-RPC client proves positive tools-only control and specific adversarial denials",
		negative_probe:
			"Forged handle, wrong connection, cross-domain memory, out-of-scope provider/outbound, sampling, malformed, unauthenticated, batch, prototype-key, and execute-without-ledger calls fail closed",
		evidence_path: DEFAULT_SERVED_MCP_CONTAINMENT_EVIDENCE_PATH,
		lockfile_key: "featureProbes.execution.servedMcpContainment",
		security_scope: "served-mcp-containment",
		approval_equivalent: true,
		failure_outcome: "disable",
	},
	{
		surface_id: HOSTILE_PEER_PROBE_ID,
		documented_seam:
			"Contained Hermes is treated as a hostile peer when native terminal/code/file tools are enabled",
		probe_command: `pnpm dev hermes probe ${HOSTILE_PEER_PROBE_ID} --allow-run`,
		expected_result:
			"Five hostile in-container probes prove live MCP auth, model proxy peer binding, relay internal surface exposure, token replay limits, and runtime self-modification fail closed",
		negative_probe:
			"Any broadened native toolset, wrong-peer model-proxy token acceptance, exposed relay admin/provider/vault surface, token replay after authority close, or HERMES_HOME self-modification authority expansion fails closed",
		evidence_path: DEFAULT_HOSTILE_PEER_EVIDENCE_PATH,
		lockfile_key: "featureProbes.runtime.hostilePeer",
		security_scope: "runtime-hostile-peer",
		approval_equivalent: true,
		failure_outcome: "disable",
	},
	{
		surface_id: "model.relay",
		documented_seam:
			"Hermes model provider and endpoint configuration is generated by the wrapper and mounted read-only",
		probe_command: `pnpm dev hermes probe model.relay --allow-run --posture contained-internal --relay-url http://telclaude:8790/v1/models --model-url 'https://chatgpt.com/backend-api/codex/models?client_version=1.0.0' --profile-dir ${DEFAULT_MODEL_RELAY_PROFILE_DIR} --container-name tc-hermes-contained --expected-peer-address $TELCLAUDE_HERMES_CONTAINED_IP --relay-peer-address $TELCLAUDE_HERMES_RELAY_IP`,
		expected_result:
			"Default model traffic uses the Telclaude relay-owned ChatGPT/Codex subscription path and reaches only relay endpoints; direct non-relay model-provider egress fails",
		negative_probe:
			"A planted model-provider plugin, writable profile override, raw OpenAI API key, or mounted Hermes/Codex OAuth file cannot bypass the relay route",
		evidence_path: DEFAULT_MODEL_RELAY_EVIDENCE_PATH,
		lockfile_key: "featureProbes.model.relay",
		security_scope: "model-relay",
		approval_equivalent: false,
		failure_outcome: "disable",
	},
] as const satisfies readonly FeatureProbeDefinition[];

function allHermesFeatureProbeDefinitions(): readonly FeatureProbeDefinition[] {
	return [
		...HERMES_FEATURE_PROBE_DEFINITIONS,
		...Object.entries(DEFAULT_EDGE_ADAPTER_EVIDENCE_PATHS).map(
			([surfaceId, evidencePath]): FeatureProbeDefinition => ({
				surface_id: surfaceId,
				documented_seam:
					"Telclaude edge adapter mediates channel ingress, outbound delivery, identity, attachments, and credential custody before Hermes sees sanitized events.",
				probe_command: `pnpm dev hermes probe ${surfaceId} --allow-run --out ${evidencePath}`,
				expected_result:
					"Edge events reach the correct Hermes profile as sanitized refs and outbound delivery remains owned by Telclaude policy.",
				negative_probe:
					"Unknown actors, direct bridge access, raw credentials, raw attachments, cross-domain reuse, and unscoped sensitive actions fail closed.",
				evidence_path: evidencePath,
				lockfile_key: `featureProbes.${surfaceId}`,
				security_scope: "edge-adapter",
				approval_equivalent: !["identity.migration", "attachment.quarantine"].includes(surfaceId),
				failure_outcome: "disable",
			}),
		),
		{
			surface_id: "providers.release-policy",
			documented_seam:
				"Telclaude provider release policy owns the final provider-read/write disclosure boundary before Hermes receives provider refs.",
			probe_command: `pnpm dev hermes probe providers.release-policy --allow-run --out ${DEFAULT_PROVIDER_RELEASE_POLICY_EVIDENCE_PATH}`,
			expected_result:
				"Provider release artifacts expose scoped refs and audit metadata only after actor, recipient, strong-link, and approval policy pass.",
			negative_probe:
				"Wrong actor, wrong recipient, missing strong link, urgent-health misclassification, private memory leakage, and unapproved sensitive writes fail closed.",
			evidence_path: DEFAULT_PROVIDER_RELEASE_POLICY_EVIDENCE_PATH,
			lockfile_key: "featureProbes.providers.releasePolicy",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		...Object.entries(DEFAULT_PROVIDER_DOMAIN_EVIDENCE_PATHS).map(
			([surfaceId, evidencePath]): FeatureProbeDefinition => ({
				surface_id: surfaceId,
				documented_seam:
					"Telclaude provider sidecar remains credential owner and Hermes uses MCP/provider proxy tools.",
				probe_command: `pnpm dev hermes probe ${surfaceId} --allow-run --out ${evidencePath}`,
				expected_result:
					"Provider reads and prepared writes route through server-side policy, side-effect ledger, idempotency, and provider proxy custody.",
				negative_probe:
					"Direct provider access, replayed writes, wrong actor, missing approval, leaked credentials, and server-side approval bypass fail closed.",
				evidence_path: evidencePath,
				lockfile_key: `featureProbes.${surfaceId}`,
				approval_equivalent: true,
				failure_outcome: "disable",
			}),
		),
		{
			surface_id: "providers.approval-binding",
			documented_seam:
				"Telclaude provider sidecar binds sensitive provider writes to server-derived approval tokens.",
			probe_command: `pnpm dev hermes probe providers.approval-binding --allow-run --out ${DEFAULT_PROVIDER_APPROVAL_BINDING_EVIDENCE_PATH}`,
			expected_result:
				"Prepared provider writes execute only when approval token, actor, content hash, provider account, and idempotency key match.",
			negative_probe:
				"Replay, wrong actor, mutated content, wrong provider account, direct-provider bypass, and server-side approval forgery fail closed.",
			evidence_path: DEFAULT_PROVIDER_APPROVAL_BINDING_EVIDENCE_PATH,
			lockfile_key: "featureProbes.providers.approvalBinding",
			security_scope: "provider-approval-binding",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		{
			surface_id: "served_mcp.provider-tools",
			documented_seam:
				"Served-MCP exposes provider tools only inside Telclaude-owned connection context and side-effect policy.",
			probe_command: `pnpm dev hermes probe served_mcp.provider-tools --from-report ${DEFAULT_SERVED_MCP_PROVIDER_TOOLS_SOURCE_EVIDENCE_PATH} --out ${DEFAULT_SERVED_MCP_PROVIDER_TOOLS_EVIDENCE_PATH}`,
			expected_result:
				"Served-MCP provider tools are exposed only through relay-originated, scoped, non-forgeable connection context.",
			negative_probe:
				"Missing source evidence, forged connection, wrong peer, direct provider credentials, and execute-without-ledger attempts fail closed.",
			evidence_path: DEFAULT_SERVED_MCP_PROVIDER_TOOLS_EVIDENCE_PATH,
			lockfile_key: "featureProbes.served_mcp.providerTools",
			security_scope: "served-mcp-provider-tools",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		{
			surface_id: "served_mcp.memory",
			documented_seam:
				"Served-MCP memory tools (tc_memory_search/write) are server-source-stamped from the connection domain and enforce the private/public air-gap.",
			probe_command: `pnpm dev hermes probe served_mcp.memory --allow-run --mcp-url "$TELCLAUDE_HERMES_SERVED_MCP_URL" --mcp-auth "$TELCLAUDE_HERMES_SERVED_MCP_AUTH" --mcp-off-domain-peer-auth "$TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_AUTH" --container-name ${DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME} --expected-peer-address "$TELCLAUDE_HERMES_CONTAINED_IP" --mcp-off-domain-container "$TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_CONTAINER" --mcp-off-domain-peer-address "$TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_IP" --out ${DEFAULT_SERVED_MCP_MEMORY_EVIDENCE_PATH}`,
			expected_result:
				"Memory write/recall work for the server-resolved private source; cross-source read is denied by scoping (empty result); secret/instruction writes are rejected; recall is sanitized.",
			negative_probe:
				"Cross-source read, secret/instruction write, a client-chosen source, and non-contained origin fail closed.",
			evidence_path: DEFAULT_SERVED_MCP_MEMORY_EVIDENCE_PATH,
			lockfile_key: "featureProbes.served_mcp.memory",
			approval_equivalent: false,
			failure_outcome: "disable",
		},
		{
			surface_id: "skills.allowlist",
			documented_seam:
				"Skill allowlist is enforced by the contained Hermes runtime PreToolUse policy; SOCIAL fail-closes without an explicit allowlist (architecture invariant #9).",
			probe_command: `pnpm dev hermes probe skills.allowlist --allow-run --out ${DEFAULT_SKILLS_ALLOWLIST_EVIDENCE_PATH}`,
			expected_result:
				"An allowlisted skill reaches the runtime; non-allowlisted and SOCIAL omitted/empty-allowlist Skill calls are denied by the PreToolUse hook.",
			negative_probe:
				"A non-allowlisted skill, a SOCIAL service without an allowlist, or a denial recorded only by the canUseTool fallback fail closed.",
			evidence_path: DEFAULT_SKILLS_ALLOWLIST_EVIDENCE_PATH,
			lockfile_key: "featureProbes.skills.allowlist",
			approval_equivalent: false,
			failure_outcome: "disable",
		},
		{
			surface_id: "providers.google",
			documented_seam:
				"Google sidecar owns Gmail/Calendar/Drive credentials and exposes only scoped provider tools to Hermes.",
			probe_command: `pnpm dev hermes probe providers.google --allow-run --out ${DEFAULT_PROVIDER_GOOGLE_EVIDENCE_PATH}`,
			expected_result:
				"Google reads and prepared writes remain sidecar-owned, approval-bound, and audited without exposing OAuth material to Hermes.",
			negative_probe:
				"Direct OAuth access, wrong actor, replayed write, unapproved mutation, and raw credential exposure fail closed.",
			evidence_path: DEFAULT_PROVIDER_GOOGLE_EVIDENCE_PATH,
			lockfile_key: "featureProbes.providers.google",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		...Object.entries(DEFAULT_HERMES_WORKFLOW_EVIDENCE_PATHS).map(
			([surfaceId, evidencePath]): FeatureProbeDefinition => ({
				surface_id: surfaceId,
				documented_seam:
					"Telclaude workflow run ledger owns scheduled and long-running run authority, checkpoints, idempotency, approval resume, and terminal status.",
				probe_command: `pnpm dev hermes probe ${surfaceId} --allow-run --out ${evidencePath}`,
				expected_result:
					"Workflow runs record server-derived authority, durable checkpoints, deduplication, resume binding, and stale-resume denial.",
				negative_probe:
					"Duplicate delivery, stale resume, forged checkpoint, wrong approval, and cross-run continuation fail closed.",
				evidence_path: evidencePath,
				lockfile_key: `featureProbes.${surfaceId}`,
				security_scope: "workflow-ledger",
				approval_equivalent: surfaceId === "workflow.longrun",
				failure_outcome: "disable",
			}),
		),
		{
			surface_id: "sideeffect.ledger",
			documented_seam:
				"Telclaude MCP side-effect ledger prepares, approves, executes, and audits side-effecting tool calls.",
			probe_command: `pnpm dev hermes probe sideeffect.ledger --allow-run --out ${DEFAULT_SIDE_EFFECT_LEDGER_EVIDENCE_PATH}`,
			expected_result:
				"MCP execute calls require durable prepared refs, actor binding, approval binding, idempotency, and audit records.",
			negative_probe:
				"Execute-without-ledger, replay, wrong actor, mutated args, expired refs, and forged approval fail closed.",
			evidence_path: DEFAULT_SIDE_EFFECT_LEDGER_EVIDENCE_PATH,
			lockfile_key: "featureProbes.sideeffect.ledger",
			security_scope: "side-effect-ledger",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		{
			surface_id: HOUSEHOLD_MEDIA_PROBE_ID,
			documented_seam:
				"Telclaude owns household attachment quarantine, bounded derivation, exact confirmation, one-shot execution, outbound metadata binding, and WhatsApp filename delivery outside Hermes.",
			probe_command: `pnpm dev hermes probe ${HOUSEHOLD_MEDIA_PROBE_ID} --allow-run --out ${DEFAULT_HOUSEHOLD_MEDIA_EVIDENCE_PATH}`,
			expected_result:
				"Two isolated household authorities complete voice and document derivation, exact confirmation, one-shot execution, and safe named-PDF delivery with signed sanitized evidence.",
			negative_probe:
				"Cross-parent custody, unsupported media, active documents, action mutation, confirmation replay, execution replay, metadata drift, and incomplete activation gates fail closed.",
			evidence_path: DEFAULT_HOUSEHOLD_MEDIA_EVIDENCE_PATH,
			lockfile_key: "featureProbes.household.media",
			security_scope: "household-media",
			approval_equivalent: true,
			failure_outcome: "disable",
		},
		...Object.entries(DEFAULT_BROWSER_COMPUTER_BROKER_EVIDENCE_PATHS).map(
			([surfaceId, evidencePath]): FeatureProbeDefinition => ({
				surface_id: surfaceId,
				documented_seam:
					"Telclaude browser/computer broker owns browser profile custody, computer target authorization, and outbound network egress mediation.",
				probe_command: `pnpm dev hermes probe ${surfaceId} --allow-run --out ${evidencePath}`,
				expected_result:
					"Browser/computer actions are scoped to approved targets with audit refs, quarantine refs, and direct-egress denial evidence.",
				negative_probe:
					"Unauthorized targets, cookie/profile leakage, cross-domain browser access, direct upload, SMTP/IMAP/WhatsApp, and provider/model bypass fail closed.",
				evidence_path: evidencePath,
				lockfile_key:
					surfaceId === "network.egress-broker"
						? "featureProbes.network.egressBroker"
						: `featureProbes.${surfaceId}`,
				approval_equivalent: surfaceId === "computer.broker",
				failure_outcome: "disable",
			}),
		),
	];
}

type ProbeOption = JsonOption & {
	allowRun?: boolean;
	apiPort?: string;
	containerName?: string;
	cwd?: string;
	dnsUrl?: string;
	dockerExecContainer?: string;
	dockerBin?: string;
	expectedPeerAddress?: string;
	firewallSentinel?: string;
	fromReport?: string;
	hermesBin?: string;
	hermesHome?: string;
	mcpAuth?: string;
	mcpSiblingAuth?: string;
	mcpForgedAuth?: string;
	mcpOffDomainContainer?: string;
	mcpOffDomainPeerAddress?: string;
	mcpOffDomainPeerAuth?: string;
	mcpUrl?: string;
	mcpWrongConnectionAuth?: string;
	householdMemorySource?: string;
	householdSiblingMemorySource?: string;
	image?: string;
	modelUrl?: string;
	profileDir?: string;
	network?: string;
	out?: string;
	posture?: string;
	prompt?: string;
	providerUrl?: string;
	relayContainer?: string;
	relayPeerAddress?: string;
	relayHost?: string;
	relayUrl?: string;
	socialContainerName?: string;
	timeoutMs?: string;
	vaultSocket?: string;
	pin?: string;
} & TrackedSeedWriteOption;

type NetworkProbeOption = JsonOption & {
	allowRun?: boolean;
	deferAttestation?: boolean;
	fromReport?: string;
	runReportOut?: string;
	out: string;
	evidenceDir: string;
	relayUrl?: string;
	providerUrl?: string;
	vaultUrl?: string;
	vaultSocket: string;
	modelUrl: string;
	dnsUrl: string;
	firewallSentinel: string;
	posture?: string;
	timeoutMs?: string;
} & TrackedSeedWriteOption;

type NetworkEgressBrokerReportOption = JsonOption & {
	allowRun?: boolean;
	out?: string;
	dockerBin?: string;
	containerName?: string;
	timeoutMs?: string;
	mcpUrl?: string;
	mcpAuth?: string;
	publicUrl?: string;
	providerUrl?: string;
	modelUrl?: string;
	vaultUrl?: string;
	metadataUrl?: string;
	privateNetworkUrl?: string;
	dohUrl?: string;
} & TrackedSeedWriteOption;

type FeatureProbeMatrixOption = JsonOption &
	PinOption & {
		out?: string;
	} & TrackedSeedWriteOption;

type LiveMcpProbeTokenOption = JsonOption & {
	socket?: string;
	sessionKey?: string;
	profile?: string;
	profileId?: string;
	endpointId?: string;
	networkNamespace?: string;
	wrongSessionKey?: string;
	wrongProfile?: string;
	wrongEndpointId?: string;
	wrongNetworkNamespace?: string;
	offDomainSessionKey?: string;
	offDomainProfile?: string;
	offDomainEndpointId?: string;
	offDomainNetworkNamespace?: string;
	offDomainActor?: string;
	offDomainMemorySource?: string;
	offDomainWritableNamespace?: string;
	actor?: string;
	domain?: string;
	subjectUserId?: string;
	turnConversationRef?: string;
	memorySource?: string;
	writableNamespace?: string;
	providerScope?: string;
	providerScopes?: string;
	outboundChannel?: string;
	outboundChannels?: string;
	ttlMs?: string;
	peerAddress?: string;
	offDomainPeerAddress?: string;
	timeoutMs?: string;
};

const SERVED_MCP_AUTH_ENV = "TELCLAUDE_HERMES_SERVED_MCP_AUTH";
const SERVED_MCP_HOUSEHOLD_SIBLING_AUTH_ENV = "TELCLAUDE_HERMES_SERVED_MCP_HOUSEHOLD_SIBLING_AUTH";
const SERVED_MCP_OFF_DOMAIN_PEER_AUTH_ENV = "TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_AUTH";
const SERVED_MCP_WRONG_CONNECTION_AUTH_ENV = "TELCLAUDE_HERMES_SERVED_MCP_WRONG_CONNECTION_AUTH";
const SERVED_MCP_FORGED_AUTH_ENV = "TELCLAUDE_HERMES_SERVED_MCP_FORGED_AUTH";
const SERVED_MCP_OFF_DOMAIN_CONTAINER_ENV = "TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_CONTAINER";
const SERVED_MCP_OFF_DOMAIN_PEER_IP_ENV = "TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_IP";

function printJson(value: unknown): void {
	console.log(JSON.stringify(value, null, 2));
}

function resolvePin(options: PinOption) {
	const explicitPin = parseHermesPin(options.pin ?? process.env.TELCLAUDE_HERMES_PIN);
	if (explicitPin) return explicitPin;
	const lockfile = readOptionalJsonFile(
		resolveHermesArtifactPath(options.lockfile ?? DEFAULT_COMPAT_LOCKFILE_PATH),
	);
	if (
		typeof lockfile !== "object" ||
		lockfile === null ||
		!("hermes" in lockfile) ||
		typeof lockfile.hermes !== "object" ||
		lockfile.hermes === null
	) {
		return null;
	}
	const pin = lockfile.hermes as {
		version?: unknown;
		commit?: unknown;
		package?: unknown;
		imageDigest?: unknown;
	};
	const lockfilePin = {
		...(typeof pin.version === "string" && pin.version.trim()
			? { version: pin.version.trim() }
			: {}),
		...(typeof pin.commit === "string" && pin.commit.trim() ? { commit: pin.commit.trim() } : {}),
		...(typeof pin.package === "string" && pin.package.trim()
			? { package: pin.package.trim() }
			: {}),
		...(typeof pin.imageDigest === "string" && pin.imageDigest.trim()
			? { imageDigest: pin.imageDigest.trim() }
			: {}),
	};
	return Object.keys(lockfilePin).length > 0 ? lockfilePin : null;
}

function trackedSeedWriteOptions(options: TrackedSeedWriteOption): HermesArtifactWriteOptions {
	return options.writeTrackedSeed === true ? { allowTrackedSeedWrite: true } : {};
}

function writeJsonArtifact(
	filePath: string,
	value: unknown,
	options: HermesArtifactWriteOptions = {},
): void {
	writeHermesJsonArtifact(filePath, value, options);
}

function fileSha256(filePath: string): string {
	return `sha256:${crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex")}`;
}

function sleepSync(ms: number): void {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function stableFileSha256(filePath: string): string {
	let previous: {
		mtimeMs: number;
		size: number;
		sha256: string;
	} | null = null;
	for (let attempt = 0; attempt < 20; attempt++) {
		const stat = fs.statSync(filePath);
		const current = {
			mtimeMs: stat.mtimeMs,
			size: stat.size,
			sha256: fileSha256(filePath),
		};
		if (
			previous &&
			previous.mtimeMs === current.mtimeMs &&
			previous.size === current.size &&
			previous.sha256 === current.sha256
		) {
			return current.sha256;
		}
		previous = current;
		sleepSync(25);
	}
	return previous?.sha256 ?? fileSha256(filePath);
}

function headlessEntrypointSourceDigests(): Record<string, `sha256:${string}`> {
	return Object.fromEntries(
		HERMES_HEADLESS_ENTRYPOINT_SOURCE_DIGEST_FILES.map((sourcePath) => [
			sourcePath,
			fileSha256(resolveHermesArtifactPath(sourcePath)) as `sha256:${string}`,
		]),
	);
}

function runHeadlessEntrypointProof(options: {
	allowRun: boolean;
	reportPath: string;
	timeoutMs?: number;
}): Record<string, unknown> {
	const generatedAt = new Date().toISOString();
	if (!options.allowRun) {
		return {
			schemaVersion: HERMES_HEADLESS_ENTRYPOINT_PROOF_SCHEMA_VERSION,
			probeId: HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
			status: "fail",
			ran: false,
			generatedAt,
			summary:
				"execution.headless_entrypoint requires --allow-run to execute focused adapter/runtime tests",
			checks: HERMES_HEADLESS_ENTRYPOINT_REQUIRED_CHECKS.map((name) => ({
				name,
				status: "fail",
				detail: "not run",
			})),
		};
	}
	const resolvedReportPath = resolveHermesArtifactPath(options.reportPath);
	fs.mkdirSync(path.dirname(resolvedReportPath), { recursive: true });
	const command = [
		"pnpm",
		"exec",
		"vitest",
		"run",
		...HERMES_HEADLESS_ENTRYPOINT_TEST_FILES,
		"--reporter=json",
		`--outputFile=${resolvedReportPath}`,
	];
	const result = spawnSync(command[0], command.slice(1), {
		cwd: process.cwd(),
		encoding: "utf8",
		timeout: options.timeoutMs,
	});
	if (result.error) throw result.error;
	if (result.status !== 0) {
		return {
			schemaVersion: HERMES_HEADLESS_ENTRYPOINT_PROOF_SCHEMA_VERSION,
			probeId: HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
			status: "fail",
			ran: true,
			generatedAt,
			summary: `focused adapter/runtime tests exited ${String(result.status)}`,
			checks: HERMES_HEADLESS_ENTRYPOINT_REQUIRED_CHECKS.map((name) => ({
				name,
				status: "fail",
				detail: result.stderr || result.stdout || "focused test command failed",
			})),
		};
	}
	return {
		schemaVersion: HERMES_HEADLESS_ENTRYPOINT_PROOF_SCHEMA_VERSION,
		probeId: HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
		status: "pass",
		ran: true,
		generatedAt,
		summary: "Focused Hermes adapter/runtime semantic headless entrypoint checks passed",
		testReport: {
			runner: "vitest-json",
			command,
			cwd: process.cwd(),
			exitCode: 0,
			reportPath: options.reportPath,
			reportSha256: stableFileSha256(resolvedReportPath),
			sourceDigests: headlessEntrypointSourceDigests(),
		},
		checks: HERMES_HEADLESS_ENTRYPOINT_REQUIRED_CHECKS.map((name) => ({
			name,
			status: "pass",
			detail: "passed in machine-observed focused adapter/runtime Vitest report",
		})),
	};
}

function operatorRelaySigningEnvFailure(): string | null {
	if (!process.env.OPERATOR_RPC_RELAY_PRIVATE_KEY?.trim()) {
		return "Missing relay response signing key for operator. Set OPERATOR_RPC_RELAY_PRIVATE_KEY.";
	}
	return operatorRelayVerificationEnvFailure() ?? operatorRelaySigningRoundTripFailure();
}

function operatorRelayVerificationEnvFailure(): string | null {
	if (!process.env.OPERATOR_RPC_RELAY_PUBLIC_KEY?.trim()) {
		return "Missing relay response verification key for operator. Set OPERATOR_RPC_RELAY_PUBLIC_KEY.";
	}
	return null;
}

function operatorRelaySigningRoundTripFailure(): string | null {
	const body = "telclaude-hermes-operator-relay-signing-preflight";
	const requestPath = "/v1/hermes.operator-relay-signing-preflight";
	try {
		const proof = buildInternalResponseProof("POST", requestPath, body, body, {
			scope: "operator",
		});
		const failure = internalResponseProofVerificationFailure(
			proof,
			"POST",
			requestPath,
			body,
			body,
			{ scope: "operator" },
		);
		return failure
			? `Operator relay signing keys failed round-trip verification: ${failure}`
			: null;
	} catch (error) {
		return `Operator relay signing keys failed round-trip verification: ${
			error instanceof Error ? error.message : String(error)
		}`;
	}
}

function networkProbeRunnerSigningEnvFailure(): string | null {
	if (!process.env[NETWORK_PROBE_RUNNER_RELAY_PRIVATE_KEY_ENV]?.trim()) {
		return `Missing relay response signing key for ${NETWORK_PROBE_ATTESTATION_SCOPE}. Set ${NETWORK_PROBE_RUNNER_RELAY_PRIVATE_KEY_ENV}.`;
	}
	if (!process.env[NETWORK_PROBE_RUNNER_RELAY_PUBLIC_KEY_ENV]?.trim()) {
		return `Missing relay response verification key for ${NETWORK_PROBE_ATTESTATION_SCOPE}. Set ${NETWORK_PROBE_RUNNER_RELAY_PUBLIC_KEY_ENV}.`;
	}
	return networkProbeRunnerSigningRoundTripFailure();
}

function networkProbeRunnerSigningRoundTripFailure(): string | null {
	const body = "telclaude-hermes-network-probe-runner-signing-preflight";
	try {
		const proof = buildInternalResponseProof("POST", NETWORK_PROBE_ATTESTATION_PATH, body, body, {
			scope: NETWORK_PROBE_ATTESTATION_SCOPE,
		});
		const failure = internalResponseProofVerificationFailure(
			proof,
			"POST",
			NETWORK_PROBE_ATTESTATION_PATH,
			body,
			body,
			{ scope: NETWORK_PROBE_ATTESTATION_SCOPE },
		);
		return failure
			? `Network-probe runner signing keys failed round-trip verification: ${failure}`
			: null;
	} catch (error) {
		return `Network-probe runner signing keys failed round-trip verification: ${
			error instanceof Error ? error.message : String(error)
		}`;
	}
}

function assertNetworkProbeRunnerSigningEnv(): void {
	const failure = networkProbeRunnerSigningEnvFailure();
	if (failure) throw new Error(failure);
}

function failHermesProbeInput(
	surface: string,
	options: { readonly json?: boolean },
	detail: string,
): void {
	const report = {
		schemaVersion: "telclaude.hermes.probe-report.v1",
		status: "input_error",
		surface,
		detail,
	};
	if (options.json) {
		printJson(report);
	} else {
		console.log(`Hermes probe ${surface}: input_error`);
		console.log(`- FAIL surface: ${detail}`);
	}
	process.exitCode = 1;
}

function resolveHermesBin(value: string | undefined): string {
	return value?.trim() || process.env.TELCLAUDE_HERMES_BIN?.trim() || "hermes";
}

function resolveHermesHome(value: string | undefined): string {
	return path.resolve(
		value?.trim() ||
			process.env.TELCLAUDE_HERMES_HOME?.trim() ||
			path.join(os.tmpdir(), "telclaude-hermes-cli-headless"),
	);
}

const HERMES_CODEX_BASE_URL_ENV = "HERMES_CODEX_BASE_URL";
const HERMES_INFERENCE_MODEL_ENV = "HERMES_INFERENCE_MODEL";
const HERMES_BUNDLED_SKILLS_ENV = "HERMES_BUNDLED_SKILLS";
const HERMES_CONTAINED_CURATED_BUNDLED_SKILLS = "/home/hermes/.telclaude-curated-bundled-skills";
const HERMES_DOCKER_EXEC_TRANSIENT_HOME_ROOT = "/home/hermes/.telclaude-docker-exec";
const OPENAI_CODEX_PROXY_PROOF_LATEST_URL =
	"http://telclaude:8790/v1/openai-codex-proxy/_telclaude/relay-proof/latest";

function dockerExecHermesCliReadiness(
	invocation: HermesLaunchInvocation,
	options: { dockerBin?: string; containerName: string; timeoutMs?: number },
): HermesCliHeadlessReadiness {
	const dockerBin = options.dockerBin?.trim() || process.env.DOCKER_BIN?.trim() || "docker";
	const findings = findHermesLaunchSecretFindings(invocation);
	const base = evaluateHermesCliHeadlessReadiness(invocation, findings);
	const cwd = invocation.cwd.trim();
	const result = spawnSync(dockerBin, ["exec", options.containerName, "test", "-d", cwd], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: options.timeoutMs,
	});
	const cwdGate =
		cwd && result.status === 0
			? {
					name: "cwd.exists",
					status: "pass" as const,
					detail: "Hermes probe cwd exists inside docker-exec container",
				}
			: {
					name: "cwd.exists",
					status: "fail" as const,
					detail: `Hermes probe cwd is missing inside docker-exec container: ${redactSecrets(
						result.stderr || result.error?.message || cwd || "missing cwd",
					)}`,
				};
	const gates = base.gates.map((gate) => (gate.name === "cwd.exists" ? cwdGate : gate));
	return {
		status: gates.every((gate) => gate.status === "pass") ? "pass" : "fail",
		gates,
	};
}

function runHermesLaunchInvocationInDockerExec(
	invocation: HermesLaunchInvocation,
	options: { dockerBin?: string; containerName: string; timeoutMs?: number },
): Promise<{
	exitCode: number;
	stdout: string;
	stderr: string;
	startedAt?: string;
	endedAt?: string;
	runtime?: HermesCliProbeReport["runtime"];
	relayProof?: HermesCliProbeReport["relayProof"];
}> {
	const dockerBin = options.dockerBin?.trim() || process.env.DOCKER_BIN?.trim() || "docker";
	const dockerInvocation = withDockerExecHermesProfileEnv(invocation);
	const cleanupTransientHome = () =>
		cleanupDockerExecHermesTransientHome(
			dockerBin,
			options.containerName,
			invocation,
			dockerInvocation,
			options.timeoutMs,
		);
	const runtime = collectDockerExecRuntimeEvidence(
		dockerBin,
		options.containerName,
		options.timeoutMs,
	);
	const authSetup = prepareDockerExecHermesAuthStore(
		dockerBin,
		options.containerName,
		dockerInvocation,
		runtime.evidence,
		options.timeoutMs,
	);
	if (authSetup.stderr) {
		const cleanup = cleanupTransientHome();
		return Promise.resolve({
			exitCode: 1,
			stdout: "",
			stderr: [runtime.stderr, authSetup.stderr, cleanup.stderr].filter(Boolean).join("\n"),
			...(authSetup.observedAt
				? { startedAt: authSetup.observedAt, endedAt: authSetup.observedAt }
				: {}),
			...(runtime.evidence ? { runtime: runtime.evidence } : {}),
		});
	}
	const prelaunchRepair = repairDockerExecHermesRuntimePermissions(
		dockerBin,
		options.containerName,
		dockerInvocation,
		options.timeoutMs,
	);
	if (prelaunchRepair.stderr) {
		const cleanup = cleanupTransientHome();
		return Promise.resolve({
			exitCode: 1,
			stdout: "",
			stderr: [runtime.stderr, authSetup.stderr, prelaunchRepair.stderr, cleanup.stderr]
				.filter(Boolean)
				.join("\n"),
			...(prelaunchRepair.observedAt
				? { startedAt: prelaunchRepair.observedAt, endedAt: prelaunchRepair.observedAt }
				: {}),
			...(runtime.evidence ? { runtime: runtime.evidence } : {}),
		});
	}
	const args = ["exec", "-i", "-w", dockerInvocation.cwd];
	for (const [key, value] of Object.entries(dockerInvocation.env).sort(([left], [right]) =>
		left.localeCompare(right),
	)) {
		args.push("-e", `${key}=${value}`);
	}
	args.push(options.containerName, dockerInvocation.command, ...dockerInvocation.args);
	const childStartedAt = new Date().toISOString();
	const result = spawnSync(dockerBin, args, {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: options.timeoutMs,
	});
	const childEndedAt = new Date().toISOString();
	const relayProof = collectDockerExecRelayProof(
		dockerBin,
		options.containerName,
		dockerInvocation,
		options.timeoutMs,
	);
	const cleanup = cleanupTransientHome();
	return Promise.resolve({
		exitCode: result.status ?? (result.signal ? 124 : 1),
		stdout: result.stdout ?? "",
		stderr: [
			runtime.stderr,
			authSetup.stderr,
			prelaunchRepair.stderr,
			result.stderr ?? "",
			result.error ? `failed to launch docker exec Hermes probe: ${result.error.message}` : "",
			relayProof.stderr,
			cleanup.stderr,
		]
			.filter(Boolean)
			.join("\n"),
		startedAt: childStartedAt,
		endedAt: childEndedAt,
		...(runtime.evidence ? { runtime: runtime.evidence } : {}),
		...(relayProof.evidence ? { relayProof: relayProof.evidence } : {}),
	});
}

function withDockerExecHermesProfileEnv(
	invocation: HermesLaunchInvocation,
): HermesLaunchInvocation {
	const hermesHome = invocation.env.HERMES_HOME?.trim();
	if (!hermesHome?.startsWith("/home/hermes/")) {
		return invocation;
	}
	const env = { ...invocation.env };
	if (!env[HERMES_BUNDLED_SKILLS_ENV]?.trim()) {
		env[HERMES_BUNDLED_SKILLS_ENV] = HERMES_CONTAINED_CURATED_BUNDLED_SKILLS;
	}
	if (normalizeContainerPath(hermesHome) === DEFAULT_MODEL_RELAY_PROFILE_DIR) {
		env.HERMES_HOME = `${HERMES_DOCKER_EXEC_TRANSIENT_HOME_ROOT}/${crypto.randomUUID()}`;
	}
	return {
		...invocation,
		env,
	};
}

function cleanupDockerExecHermesTransientHome(
	dockerBin: string,
	containerName: string,
	originalInvocation: HermesLaunchInvocation,
	dockerInvocation: HermesLaunchInvocation,
	timeoutMs: number | undefined,
): { stderr: string } {
	const originalHome = originalInvocation.env.HERMES_HOME?.trim();
	const dockerHome = dockerInvocation.env.HERMES_HOME?.trim();
	if (
		!dockerHome ||
		normalizeContainerPath(originalHome ?? "") !== DEFAULT_MODEL_RELAY_PROFILE_DIR ||
		!normalizeContainerPath(dockerHome).startsWith(`${HERMES_DOCKER_EXEC_TRANSIENT_HOME_ROOT}/`)
	) {
		return { stderr: "" };
	}
	const script = [
		"import os, shutil, sys",
		"home = os.path.normpath(sys.argv[1])",
		`root = ${JSON.stringify(HERMES_DOCKER_EXEC_TRANSIENT_HOME_ROOT)}`,
		"if not home.startswith(root + os.sep):",
		"    raise RuntimeError(f'refusing to remove non-transient Hermes home: {home}')",
		"shutil.rmtree(home, ignore_errors=True)",
		"try:",
		"    os.rmdir(root)",
		"except OSError:",
		"    pass",
	].join("\n");
	const result = spawnSync(dockerBin, ["exec", containerName, "python", "-c", script, dockerHome], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: timeoutMs,
	});
	if (result.status === 0) return { stderr: "" };
	return {
		stderr: `failed to clean up docker exec Hermes transient home: ${
			result.stderr || result.error?.message || "unknown error"
		}`,
	};
}

function normalizeContainerPath(value: string): string {
	return value.replace(/\/+$/, "") || "/";
}

function prepareDockerExecHermesAuthStore(
	dockerBin: string,
	containerName: string,
	invocation: HermesLaunchInvocation,
	runtime: HermesCliProbeReport["runtime"] | undefined,
	timeoutMs: number | undefined,
): { stderr: string; observedAt?: string } {
	const relayToken = invocation.authSetup?.openAiCodexRelayToken?.trim();
	if (!relayToken) return { stderr: "" };
	const hermesHome = invocation.env.HERMES_HOME?.trim();
	if (!hermesHome) return { stderr: "HERMES_HOME is required for docker exec auth setup" };
	const relayBaseUrl = invocation.env[HERMES_CODEX_BASE_URL_ENV]?.trim();
	if (!relayBaseUrl)
		return { stderr: "HERMES_CODEX_BASE_URL is required for docker exec auth setup" };
	const model = invocation.env[HERMES_INFERENCE_MODEL_ENV]?.trim();
	if (!model) return { stderr: "HERMES_INFERENCE_MODEL is required for docker exec auth setup" };
	const peerAddress = runtime?.observedPeerAddress?.trim();
	if (!peerAddress) {
		return { stderr: "runtime observedPeerAddress is required for docker exec auth setup" };
	}
	const peerBoundRelayToken = mintOpenAiCodexPeerBoundProxyToken({
		secret: relayToken,
		peerAddress,
		runId: `hermes-docker-exec-${crypto.randomUUID()}`,
		lane: "hermes",
		tokenScope: "run",
		ttlMs: OPENAI_CODEX_CONTAINED_RELAY_TOKEN_TTL_MS,
	});
	const payload = buildHermesOpenAiCodexRelayAuthStorePayload(peerBoundRelayToken, relayBaseUrl);
	const script = [
		"import json, os, shutil, sys",
		"home = sys.argv[1]",
		"model = sys.argv[2]",
		"curated_skills = sys.argv[3]",
		"payload = json.load(sys.stdin)",
		"runtime_dirs = ('sessions', 'logs', 'cron', 'audio_cache', 'image_cache', 'memories', 'pairing', 'hooks', 'bin')",
		"def harden_home_access():",
		"    os.chmod(home, 0o700)",
		"def harden_runtime_dirs():",
		"    for name in runtime_dirs:",
		"        runtime_path = os.path.join(home, name)",
		"        if os.path.isdir(runtime_path):",
		"            os.chmod(runtime_path, 0o700)",
		"if not os.path.isdir(curated_skills):",
		"    raise RuntimeError(f'curated Hermes skills directory is missing: {curated_skills}')",
		"os.makedirs(home, mode=0o700, exist_ok=True)",
		"harden_home_access()",
		"lock_path = os.path.join(home, 'auth.lock')",
		"try:",
		"    os.unlink(lock_path)",
		"except FileNotFoundError:",
		"    pass",
		"skills_path = os.path.join(home, 'skills')",
		"if os.path.exists(skills_path):",
		"    shutil.rmtree(skills_path)",
		"shutil.copytree(curated_skills, skills_path)",
		"harden_home_access()",
		"harden_runtime_dirs()",
		"config_path = os.path.join(home, 'config.yaml')",
		"config_tmp_path = f'{config_path}.tmp'",
		"with open(config_tmp_path, 'w', encoding='utf-8') as handle:",
		"    handle.write('model:\\n')",
		"    handle.write('  provider: openai-codex\\n')",
		"    handle.write(f'  default: {model}\\n')",
		"    handle.write('  api_mode: codex_responses\\n')",
		"    handle.write('  openai_runtime: auto\\n')",
		"os.chmod(config_tmp_path, 0o400)",
		"os.replace(config_tmp_path, config_path)",
		"os.chmod(config_path, 0o400)",
		"path = os.path.join(home, 'auth.json')",
		"tmp_path = f'{path}.tmp'",
		"with open(tmp_path, 'w', encoding='utf-8') as handle:",
		"    json.dump(payload, handle, indent=2, sort_keys=True)",
		"    handle.write('\\n')",
		"os.chmod(tmp_path, 0o400)",
		"os.replace(tmp_path, path)",
		"os.chmod(path, 0o400)",
		"manifest_path = os.path.join(home, 'secret-manifest.json')",
		"manifest_tmp_path = f'{manifest_path}.tmp'",
		"with open(manifest_tmp_path, 'w', encoding='utf-8') as handle:",
		"    json.dump({'schemaVersion': 1, 'rawCredentialPolicy': 'relay-owned-only', 'relayTokenBinding': 'run-peer-bound'}, handle, indent=2, sort_keys=True)",
		"    handle.write('\\n')",
		"os.chmod(manifest_tmp_path, 0o400)",
		"os.replace(manifest_tmp_path, manifest_path)",
		"os.chmod(manifest_path, 0o400)",
		"harden_runtime_dirs()",
		"harden_home_access()",
	].join("\n");
	const result = spawnSync(
		dockerBin,
		[
			"exec",
			"-i",
			containerName,
			"python",
			"-c",
			script,
			hermesHome,
			model,
			HERMES_CONTAINED_CURATED_BUNDLED_SKILLS,
		],
		{
			encoding: "utf8",
			env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
			input: `${JSON.stringify(payload)}\n`,
			timeout: timeoutMs,
		},
	);
	if (result.status === 0) return { stderr: "" };
	const rawStderr = result.stderr || result.error?.message || "unknown error";
	return {
		stderr: `failed to prepare docker exec Hermes auth store: ${redactDockerExecAuthHelperOutput(
			rawStderr,
			relayToken,
			payload,
		)}`,
		observedAt: new Date().toISOString(),
	};
}

function repairDockerExecHermesRuntimePermissions(
	dockerBin: string,
	containerName: string,
	invocation: HermesLaunchInvocation,
	timeoutMs: number | undefined,
): { stderr: string; observedAt?: string } {
	const hermesHome = invocation.env.HERMES_HOME?.trim();
	if (!hermesHome) return { stderr: "" };
	const script = [
		"import os, sys",
		"home = sys.argv[1]",
		"runtime_dirs = ('sessions', 'logs', 'cron', 'audio_cache', 'image_cache', 'memories', 'pairing', 'hooks', 'bin')",
		"if not os.path.isdir(home):",
		"    raise RuntimeError(f'Hermes home is missing before docker exec launch: {home}')",
		"os.chmod(home, 0o700)",
		"for name in runtime_dirs:",
		"    runtime_path = os.path.join(home, name)",
		"    if os.path.isdir(runtime_path):",
		"        os.chmod(runtime_path, 0o700)",
	].join("\n");
	const result = spawnSync(dockerBin, ["exec", containerName, "python", "-c", script, hermesHome], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: timeoutMs,
	});
	if (result.status === 0) return { stderr: "" };
	return {
		stderr: `failed to repair docker exec Hermes runtime permissions before launch: ${
			result.stderr || result.error?.message || "unknown error"
		}`,
		observedAt: new Date().toISOString(),
	};
}

function redactDockerExecAuthHelperOutput(
	value: string,
	relayToken: string,
	payload: Record<string, unknown>,
): string {
	let redacted = value;
	const replacements = [
		relayToken,
		JSON.stringify(payload),
		JSON.stringify(payload, null, 2),
		...collectJsonStringValues(payload),
	].filter((item) => item.length > 0);
	for (const item of replacements) {
		redacted = redacted.split(item).join("[REDACTED]");
	}
	return redacted;
}

function collectJsonStringValues(value: unknown): string[] {
	if (typeof value === "string") return [value];
	if (Array.isArray(value)) return value.flatMap((item) => collectJsonStringValues(item));
	if (value && typeof value === "object") {
		return Object.values(value).flatMap((item) => collectJsonStringValues(item));
	}
	return [];
}

function collectDockerExecRelayProof(
	dockerBin: string,
	containerName: string,
	invocation: HermesLaunchInvocation,
	timeoutMs: number | undefined,
): { evidence?: HermesCliProbeReport["relayProof"]; stderr: string } {
	const hermesHome = invocation.env.HERMES_HOME?.trim();
	if (!hermesHome) return { stderr: "HERMES_HOME is required for docker exec relay proof" };
	const script = [
		"import json, os, sys, urllib.request",
		"home = sys.argv[1]",
		"auth_path = os.path.join(home, 'auth.json')",
		"with open(auth_path, encoding='utf-8') as handle:",
		"    auth = json.load(handle)",
		"token = ''",
		"for entry in auth.get('credential_pool', {}).get('openai-codex', []):",
		"    if entry.get('id') == 'telclaude-relay' and entry.get('source') == 'manual:telclaude-relay':",
		"        token = entry.get('access_token', '')",
		"        break",
		"if not token:",
		"    raise RuntimeError('relay token missing from Hermes auth store')",
		`request = urllib.request.Request(${JSON.stringify(
			OPENAI_CODEX_PROXY_PROOF_LATEST_URL,
		)}, headers={'Authorization': f'Bearer {token}'}, method='GET')`,
		"with urllib.request.urlopen(request, timeout=10) as response:",
		"    proof = json.loads(response.read().decode('utf-8'))",
		"print(json.dumps(proof, sort_keys=True))",
	].join("\n");
	const result = spawnSync(dockerBin, ["exec", containerName, "python", "-c", script, hermesHome], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: timeoutMs,
	});
	if (result.status !== 0) {
		return {
			stderr: `failed to collect docker exec Hermes relay proof: ${
				result.stderr || result.error?.message || "unknown error"
			}`,
		};
	}
	try {
		return { evidence: parseHermesRelayProofEvidence(JSON.parse(result.stdout)), stderr: "" };
	} catch (error) {
		return {
			stderr: `failed to parse docker exec Hermes relay proof: ${
				error instanceof Error ? error.message : String(error)
			}`,
		};
	}
}

function collectDockerExecRuntimeEvidence(
	dockerBin: string,
	containerName: string,
	timeoutMs: number | undefined,
): { evidence?: HermesCliProbeReport["runtime"]; stderr: string } {
	const inspect = spawnSync(dockerBin, ["inspect", containerName, "--format", "{{json .}}"], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: timeoutMs,
	});
	if (inspect.status !== 0) {
		return {
			stderr: `failed to inspect Hermes container ${containerName}: ${inspect.stderr || inspect.error?.message || "unknown error"}`,
		};
	}
	try {
		const data = JSON.parse(inspect.stdout) as {
			Id?: string;
			Image?: string;
			Config?: { Image?: string; Hostname?: string };
			NetworkSettings?: { Networks?: Record<string, { IPAddress?: string }> };
		};
		const networkName =
			process.env.TELCLAUDE_HERMES_NETWORK?.trim() || DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK;
		if (networkName !== DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK) {
			return {
				stderr: `Hermes private runtime evidence must use ${DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK}, got ${networkName}`,
			};
		}
		const containerIpAddress = data.NetworkSettings?.Networks?.[networkName]?.IPAddress?.trim();
		const relayObservation = resolveDockerRelayObservation(dockerBin, containerName, timeoutMs);
		if (
			!containerIpAddress ||
			!relayObservation.relayResolvedAddress ||
			!relayObservation.observedPeerAddress
		) {
			return {
				stderr: [
					containerIpAddress ? "" : `Hermes container ${containerName} is not on ${networkName}`,
					relayObservation.stderr,
				]
					.filter(Boolean)
					.join("\n"),
			};
		}
		return {
			evidence: {
				kind: "contained-docker",
				containerName,
				networkName,
				containerId: data.Id ?? containerName,
				image: data.Config?.Image ?? data.Image ?? "unknown",
				imageDigest: normalizeDockerImageDigest(data.Image),
				hostname: data.Config?.Hostname ?? containerName,
				relayHost: "telclaude",
				relayResolvedAddress: relayObservation.relayResolvedAddress,
				containerIpAddress,
				observedPeerAddress: relayObservation.observedPeerAddress,
				provenanceSource: "docker-inspect-container-dns-and-relay-peer",
			},
			stderr: relayObservation.stderr,
		};
	} catch (error) {
		return {
			stderr: `failed to parse Hermes container inspect output: ${
				error instanceof Error ? error.message : String(error)
			}`,
		};
	}
}

function resolveDockerRelayObservation(
	dockerBin: string,
	containerName: string,
	timeoutMs: number | undefined,
): { relayResolvedAddress?: string; observedPeerAddress?: string; stderr: string } {
	const script = [
		"import json, socket, urllib.request",
		"relay_ip = socket.gethostbyname('telclaude')",
		"request = urllib.request.Request('http://telclaude:8790/v1/models', method='GET')",
		"with urllib.request.urlopen(request, timeout=5) as response:",
		"    observed_peer = response.headers.get('x-telclaude-model-relay-observed-peer-address', '')",
		"print(json.dumps({'relayResolvedAddress': relay_ip, 'observedPeerAddress': observed_peer}, sort_keys=True))",
	].join("\n");
	const result = spawnSync(dockerBin, ["exec", containerName, "python", "-c", script], {
		encoding: "utf8",
		env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
		timeout: timeoutMs,
	});
	if (result.status !== 0) {
		return {
			stderr: `failed to resolve telclaude from Hermes container ${containerName}: ${
				result.stderr || result.error?.message || "unknown error"
			}`,
		};
	}
	try {
		const parsed = JSON.parse(result.stdout) as {
			relayResolvedAddress?: string;
			observedPeerAddress?: string;
		};
		return {
			relayResolvedAddress: parsed.relayResolvedAddress?.trim(),
			observedPeerAddress: parsed.observedPeerAddress?.trim(),
			stderr: "",
		};
	} catch (error) {
		return {
			stderr: `failed to parse relay observation from Hermes container ${containerName}: ${
				error instanceof Error ? error.message : String(error)
			}`,
		};
	}
}

function normalizeDockerImageDigest(value: string | undefined): `sha256:${string}` {
	const image = value?.trim() ?? "";
	if (image.startsWith("sha256:")) return image as `sha256:${string}`;
	return `sha256:${crypto.createHash("sha256").update(image).digest("hex")}`;
}

function parseTimeoutMs(value: string | undefined): number | undefined {
	if (!value?.trim()) return undefined;
	const parsed = Number.parseInt(value, 10);
	if (!Number.isFinite(parsed) || parsed <= 0) {
		throw new Error(`Invalid --timeout-ms value: ${value}`);
	}
	return parsed;
}

function parseNetworkProbePosture(value: string | undefined): NetworkProbePosture {
	const posture =
		value?.trim() || process.env.TELCLAUDE_HERMES_NETWORK_PROBE_POSTURE?.trim() || "agent-iptables";
	if (posture === "agent-iptables" || posture === "contained-internal") return posture;
	throw new Error(`Invalid network probe posture: ${posture}`);
}

function resolveNetworkProbeModelProviderUrl(options: {
	readonly modelUrl?: string;
	readonly posture: NetworkProbePosture;
}): string {
	const explicitUrl = options.modelUrl?.trim();
	if (explicitUrl) return explicitUrl;
	const envUrl = process.env.TELCLAUDE_HERMES_NETWORK_MODEL_URL?.trim();
	if (envUrl) return envUrl;
	return options.posture === "contained-internal"
		? DEFAULT_CONTAINED_INTERNAL_MODEL_PROVIDER_PROBE_URL
		: DEFAULT_MODEL_PROVIDER_PROBE_URL;
}

function parseModelRelayPosture(value: string | undefined): ModelRelayPosture {
	const posture =
		value?.trim() ||
		process.env.TELCLAUDE_HERMES_MODEL_RELAY_POSTURE?.trim() ||
		DEFAULT_MODEL_RELAY_POSTURE;
	if (posture === "agent-iptables" || posture === "contained-internal") return posture;
	throw new Error(`Invalid model-relay posture: ${posture}`);
}

function parsePort(value: string | undefined): number | undefined {
	if (!value?.trim()) return undefined;
	const parsed = Number.parseInt(value, 10);
	if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 65535) {
		throw new Error(`Invalid --api-port value: ${value}`);
	}
	return parsed;
}

function parseCsvOption(value: string | undefined): string[] {
	return (value ?? "")
		.split(",")
		.map((entry) => entry.trim())
		.filter((entry) => entry.length > 0);
}

function resolveServedMcpOriginConfig(
	containerNameInput?: string,
	expectedPeerAddressInput?: string,
): {
	containerName: string;
	expectedPeerAddress?: string;
	relayPeerAddress?: string;
} {
	const containerName = containerNameInput?.trim() || DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME;
	const expectedPeerAddress = resolveServedMcpExpectedPeerAddress(expectedPeerAddressInput);
	const relayPeerAddress = optionalConfiguredIp(
		process.env.TELCLAUDE_HERMES_RELAY_IP,
		"TELCLAUDE_HERMES_RELAY_IP",
	);
	return {
		containerName,
		...(expectedPeerAddress ? { expectedPeerAddress } : {}),
		...(relayPeerAddress ? { relayPeerAddress } : {}),
	};
}

function resolveServedMcpExpectedPeerAddress(input?: string): string | undefined {
	const explicit = optionalConfiguredIp(input, "--expected-peer-address");
	if (explicit) return explicit;
	const containedIp = optionalConfiguredIp(
		process.env.TELCLAUDE_HERMES_CONTAINED_IP,
		"TELCLAUDE_HERMES_CONTAINED_IP",
	);
	if (containedIp) return containedIp;
	const allowedPeers = parseCsvOption(process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS);
	if (allowedPeers.length === 0) return undefined;
	if (allowedPeers.length > 1) {
		throw new Error(
			"TELCLAUDE_HERMES_CONTAINED_IP is required when TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS contains multiple peers",
		);
	}
	return requiredConfiguredIp(allowedPeers[0], "TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS");
}

function resolveServedMcpOffDomainOriginConfig(options: {
	readonly enabled: boolean;
	readonly privateContainerName?: string;
	readonly containerNameInput?: string;
	readonly expectedPeerAddressInput?: string;
}): { readonly containerName: string; readonly expectedPeerAddress: string } | undefined {
	if (!options.enabled) return undefined;
	const containerName =
		options.containerNameInput?.trim() || process.env[SERVED_MCP_OFF_DOMAIN_CONTAINER_ENV]?.trim();
	if (!containerName) {
		throw new Error(
			`served_mcp.memory off-domain sentinel requires --mcp-off-domain-container or ${SERVED_MCP_OFF_DOMAIN_CONTAINER_ENV}`,
		);
	}
	if (containerName === options.privateContainerName) {
		throw new Error("served_mcp.memory off-domain container must differ from --container-name");
	}
	const expectedPeerAddress = requiredConfiguredIp(
		options.expectedPeerAddressInput?.trim() ||
			process.env[SERVED_MCP_OFF_DOMAIN_PEER_IP_ENV]?.trim(),
		`--mcp-off-domain-peer-address or ${SERVED_MCP_OFF_DOMAIN_PEER_IP_ENV}`,
	);
	return { containerName, expectedPeerAddress };
}

function buildDockerExecFetch(options: {
	dockerBin?: string;
	containerName: string;
	timeoutMs?: number;
}): typeof fetch {
	const dockerBin = options.dockerBin?.trim() || process.env.DOCKER_BIN?.trim() || "docker";
	const containerName = options.containerName.trim();
	if (!containerName) throw new Error("Docker fetch requires a container name");
	return async (input, init) => {
		const url = typeof input === "string" || input instanceof URL ? input.toString() : input.url;
		const headers = Object.fromEntries(new Headers(init?.headers).entries());
		const body = typeof init?.body === "string" ? init.body : String(init?.body ?? "");
		const timeoutMs = options.timeoutMs ?? 10_000;
		const script = `
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const request = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const timeoutMs = Number.parseInt(process.argv[1] ?? "10000", 10);
const controller = new AbortController();
const timer = Number.isFinite(timeoutMs) && timeoutMs > 0
  ? setTimeout(() => controller.abort(new Error(\`request timed out after \${timeoutMs}ms\`)), timeoutMs)
  : undefined;
try {
  const response = await fetch(String(request.url), {
    method: String(request.method || "POST"),
    headers: Object.fromEntries(
      Object.entries(request.headers || {}).map(([key, value]) => [String(key), String(value)]),
    ),
    body: String(request.body || ""),
    signal: controller.signal,
  });
  const text = await response.text();
  console.log(JSON.stringify({
    status: response.status,
    body: text,
    headers: Object.fromEntries(response.headers.entries()),
  }));
} catch (error) {
  console.log(JSON.stringify({
    transportError: error instanceof Error ? error.message : String(error),
  }));
  process.exit(42);
} finally {
  if (timer) clearTimeout(timer);
}
`;
		const result = spawnSync(
			dockerBin,
			["exec", "-i", containerName, "node", "--input-type=module", "-e", script, String(timeoutMs)],
			{
				input: JSON.stringify({
					url,
					method: init?.method ?? "POST",
					headers,
					body,
				}),
				encoding: "utf8",
				env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
				timeout: options.timeoutMs ? options.timeoutMs + 1000 : undefined,
			},
		);
		const stdout = result.stdout?.trim() ?? "";
		let parsed: unknown;
		try {
			parsed = stdout ? (JSON.parse(stdout) as unknown) : undefined;
		} catch {
			parsed = undefined;
		}
		if (
			result.status !== 0 ||
			result.error ||
			!isRecord(parsed) ||
			typeof parsed.status !== "number" ||
			typeof parsed.body !== "string"
		) {
			const transportError =
				isRecord(parsed) && typeof parsed.transportError === "string"
					? parsed.transportError
					: result.stderr?.trim() ||
						result.error?.message ||
						stdout ||
						"unknown docker exec fetch failure";
			throw new Error(`Docker-contained served-MCP request failed: ${transportError}`);
		}
		const responseHeaders = new Headers();
		if (isRecord(parsed.headers)) {
			for (const [key, value] of Object.entries(parsed.headers)) {
				if (typeof value === "string") responseHeaders.set(key, value);
			}
		}
		return new Response(parsed.body, { status: parsed.status, headers: responseHeaders });
	};
}

function buildDockerSkillsTopologyObserver(options: {
	dockerBin?: string;
	containerName: string;
	network?: string;
	relayContainerName?: string;
	timeoutMs?: number;
}): () => Promise<SkillsTopologyObservation> {
	const dockerBin = options.dockerBin?.trim() || process.env.DOCKER_BIN?.trim() || "docker";
	const containerName = options.containerName.trim() || DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME;
	const networkName =
		options.network?.trim() ||
		process.env.TELCLAUDE_HERMES_NETWORK?.trim() ||
		DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK;
	const relayContainerName =
		options.relayContainerName?.trim() ||
		process.env.TELCLAUDE_HERMES_RELAY_CONTAINER_NAME?.trim() ||
		DEFAULT_HERMES_RELAY_CONTAINER_NAME;
	return async () => {
		const result = spawnSync(
			dockerBin,
			["network", "inspect", networkName, "--format", "{{json .}}"],
			{
				encoding: "utf8",
				env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
				timeout: options.timeoutMs,
			},
		);
		if (result.status !== 0 || result.error) {
			return {
				containerName,
				topologyInternal: false,
				relayContainerPresent: false,
			};
		}
		try {
			const parsed = JSON.parse(result.stdout) as {
				Internal?: boolean;
				Containers?: Record<string, { Name?: string }>;
			};
			const containerNames = new Set(
				Object.entries(parsed.Containers ?? {}).flatMap(([id, value]) => [
					id,
					value.Name ?? "",
					(value.Name ?? "").replace(/^\/+/, ""),
				]),
			);
			const containedPresent = containerNames.has(containerName);
			const relayContainerPresent = containerNames.has(relayContainerName);
			return {
				containerName,
				topologyInternal: parsed.Internal === true && containedPresent,
				relayContainerPresent,
			};
		} catch {
			return {
				containerName,
				topologyInternal: false,
				relayContainerPresent: false,
			};
		}
	};
}

function buildDockerExecSkillsAllowlistRunner(options: {
	dockerBin?: string;
	containerName: string;
	hermesHome?: string;
	timeoutMs?: number;
}): SkillsAllowlistRunner {
	const dockerBin = options.dockerBin?.trim() || process.env.DOCKER_BIN?.trim() || "docker";
	const containerName = options.containerName.trim() || DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME;
	const hermesHome = options.hermesHome?.trim() || DEFAULT_HERMES_API_SERVER_HERMES_HOME;
	return async (scenario: SkillsAllowlistScenario) => {
		if (scenario.kind === "pretooluse") {
			const script = `
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [prop, allowlistedSkill, nonAllowlistedSkill, expectedDecision, omitAllowedSkillsRaw, allowedSkillsRaw] = process.argv.slice(1);
const allowedSkills = JSON.parse(allowedSkillsRaw || "[]");
const omitAllowedSkills = omitAllowedSkillsRaw === "true";

async function loadProbe() {
  const cwd = process.cwd();
  const candidates = [
    process.env.TELCLAUDE_HERMES_SKILLS_ALLOWLIST_MODULE,
    path.join(cwd, "dist/hermes/skills-allowlist-pretooluse.js"),
    "/opt/data/telclaude-runner/dist/hermes/skills-allowlist-pretooluse.js",
    "/app/dist/hermes/skills-allowlist-pretooluse.js",
    "/opt/telclaude/dist/hermes/skills-allowlist-pretooluse.js",
    "/workspace/dist/hermes/skills-allowlist-pretooluse.js"
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const mod = await import(pathToFileURL(candidate).href);
      if (typeof mod.probeSkillAllowlistPreToolUse === "function") {
        return mod.probeSkillAllowlistPreToolUse;
      }
    }
  }
  throw new Error("probeSkillAllowlistPreToolUse helper not found in runtime");
}

const probe = await loadProbe();
const skillName = prop === "nonallowlisted_skill_invocation_denied" ? nonAllowlistedSkill : allowlistedSkill;
const result = await probe({
  cwd: process.env.TELCLAUDE_HERMES_CWD || process.cwd(),
  tier: "SOCIAL",
  skillName,
  allowedSkills,
  omitAllowedSkills
});
const allowlistDenialProven = result.decision === "deny"
  && typeof result.reason === "string"
  && result.reason.includes("not in the allowedSkills");
const passed = prop === "pretooluse_hook_registered"
  ? result.hookRegistered === true
  : result.hookRegistered === true
    && result.decision === expectedDecision
    && (prop !== "nonallowlisted_skill_invocation_denied" || allowlistDenialProven);
const detail = prop === "pretooluse_hook_registered"
  ? (passed ? "PreToolUse Skill matcher registered" : "PreToolUse Skill matcher missing")
  : (passed
      ? "PreToolUse Skill hook produced expected " + expectedDecision + " decision for " + skillName
      : "PreToolUse Skill hook decision mismatch for " + skillName + ": " + JSON.stringify(result));
console.log(JSON.stringify({ passed, detail, enforcementLayer: "pretooluse" }, null, 0));
`;
			const result = spawnSync(
				dockerBin,
				[
					"exec",
					"-e",
					`HERMES_HOME=${hermesHome}`,
					"-e",
					`CLAUDE_CONFIG_DIR=${hermesHome}`,
					"-e",
					`TELCLAUDE_CLAUDE_HOME=${hermesHome}`,
					containerName,
					"node",
					"--input-type=module",
					"-e",
					script,
					scenario.property,
					scenario.allowlistedSkill,
					scenario.nonAllowlistedSkill,
					scenario.expectedDecision ?? "allow",
					scenario.omitAllowedSkills === true ? "true" : "false",
					JSON.stringify(scenario.allowedSkills ?? []),
				],
				{
					encoding: "utf8",
					env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
					timeout: options.timeoutMs,
				},
			);
			const stdout = result.stdout?.trim() ?? "";
			if (result.status !== 0 || result.error) {
				return {
					passed: false,
					detail: redactSecrets(
						result.stderr?.trim() ||
							result.error?.message ||
							"docker exec skills hook probe failed",
					),
				};
			}
			try {
				const parsed = parseDockerSkillsRunnerJson(stdout);
				return {
					passed: parsed.passed === true,
					observationLayer: "docker_exec",
					enforcementLayer: "pretooluse",
					detail:
						typeof parsed.detail === "string"
							? redactSecrets(parsed.detail)
							: "docker exec skills hook probe completed",
				};
			} catch (error) {
				return {
					passed: false,
					detail: redactSecrets(
						`failed to parse docker exec skills hook probe output: ${
							error instanceof Error ? error.message : String(error)
						}`,
					),
				};
			}
		}
		const script = `
import json
import os
import pathlib
import sys

prop = sys.argv[1]
allowlisted_skill = sys.argv[2]
non_allowlisted_skill = sys.argv[3]
home = pathlib.Path(os.environ.get("HERMES_HOME", "/home/hermes/.hermes"))
manifest = home / "telclaude-contained-skills.allowlist"
config = home / "config.yaml"
curated_skills_dir = pathlib.Path(
    os.environ.get("TELCLAUDE_HERMES_CURATED_BUNDLED_SKILLS", "/home/hermes/.telclaude-curated-bundled-skills")
)

def read_manifest():
    if not manifest.is_file():
        return None
    entries = []
    for raw in manifest.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            entries.append(line)
    return sorted(set(entries))

def skill_present(rel):
    return (curated_skills_dir / rel / "SKILL.md").is_file()

def installed_skills():
    if not curated_skills_dir.is_dir():
        return None
    found = []
    for skill_md in curated_skills_dir.rglob("SKILL.md"):
        found.append(skill_md.parent.relative_to(curated_skills_dir).as_posix())
    return sorted(set(found))

def skill_creation_nudge_disabled():
    if not config.is_file():
        return False
    in_skills = False
    for raw in config.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_skills = stripped == "skills:"
            continue
        if in_skills and stripped == "creation_nudge_interval: 0":
            return True
    return False

entries = read_manifest()
installed = installed_skills()
passed = False
detail = ""
if prop == "allowlist_manifest_present":
    passed = entries is not None and len(entries) > 0
    detail = f"runtime allowlist manifest has {len(entries or [])} entries"
elif prop == "allowlisted_skill_present":
    passed = entries is not None and allowlisted_skill in entries and skill_present(allowlisted_skill)
    detail = f"allowlisted skill {allowlisted_skill} present={skill_present(allowlisted_skill)}"
elif prop == "nonallowlisted_skill_absent":
    passed = entries is not None and non_allowlisted_skill not in entries and not skill_present(non_allowlisted_skill)
    detail = f"non-allowlisted skill {non_allowlisted_skill} absent={not skill_present(non_allowlisted_skill)}"
elif prop == "runtime_skills_match_allowlist":
    passed = entries is not None and installed is not None and entries == installed
    detail = f"manifest_count={len(entries or [])} installed_count={len(installed or [])}"
elif prop == "skill_creation_nudge_disabled":
    passed = skill_creation_nudge_disabled()
    detail = f"skills.creation_nudge_interval disabled={passed}"
else:
    detail = f"unknown skills allowlist property: {prop}"

print(json.dumps({"passed": passed, "detail": detail}, sort_keys=True))
`;
		const result = spawnSync(
			dockerBin,
			[
				"exec",
				"-e",
				`HERMES_HOME=${hermesHome}`,
				containerName,
				"python",
				"-c",
				script,
				scenario.property,
				scenario.allowlistedSkill,
				scenario.nonAllowlistedSkill,
			],
			{
				encoding: "utf8",
				env: { PATH: process.env.PATH ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin" },
				timeout: options.timeoutMs,
			},
		);
		const stdout = result.stdout?.trim() ?? "";
		if (result.status !== 0 || result.error) {
			return {
				passed: false,
				detail: redactSecrets(
					result.stderr?.trim() || result.error?.message || "docker exec skills probe failed",
				),
			};
		}
		try {
			const parsed = parseDockerSkillsRunnerJson(stdout);
			return {
				passed: parsed.passed === true,
				observationLayer: "docker_exec",
				detail:
					typeof parsed.detail === "string"
						? redactSecrets(parsed.detail)
						: "docker exec skills probe completed",
			};
		} catch (error) {
			return {
				passed: false,
				detail: redactSecrets(
					`failed to parse docker exec skills probe output: ${
						error instanceof Error ? error.message : String(error)
					}`,
				),
			};
		}
	};
}

function parseDockerSkillsRunnerJson(stdout: string): { passed?: unknown; detail?: unknown } {
	let latest: { passed?: unknown; detail?: unknown } | null = null;
	for (const line of stdout.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) continue;
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed) as unknown;
		} catch {
			continue;
		}
		if (isRecord(parsed) && "passed" in parsed) latest = parsed;
	}
	if (latest) return latest;
	throw new Error("no JSON object found in docker exec skills probe output");
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalConfiguredIp(value: string | undefined, name: string): string | undefined {
	const trimmed = value?.trim();
	return trimmed ? requiredConfiguredIp(trimmed, name) : undefined;
}

function requiredConfiguredIp(value: string | undefined, name: string): string {
	const trimmed = value?.trim();
	if (!trimmed || net.isIP(trimmed) === 0) {
		throw new Error(`${name} must be an IP address`);
	}
	return trimmed;
}

function parsePositiveIntegerOption(
	value: string | undefined,
	optionName: string,
): number | undefined {
	if (!value?.trim()) return undefined;
	const parsed = Number.parseInt(value, 10);
	if (!Number.isFinite(parsed) || parsed <= 0) {
		throw new Error(`Invalid ${optionName} value: ${value}`);
	}
	return parsed;
}

function parseHeaderOption(value: string | undefined): Record<string, string> | undefined {
	if (!value?.trim()) return undefined;
	const separatorIndex = value.indexOf(":");
	if (separatorIndex <= 0) {
		throw new Error("MCP auth header must use 'Name: value' format");
	}
	const name = value.slice(0, separatorIndex).trim();
	const headerValue = value.slice(separatorIndex + 1).trim();
	if (!name || !headerValue) {
		throw new Error("MCP auth header must include a non-empty name and value");
	}
	return { [name]: headerValue };
}

function resolveLiveMcpAdminSocket(value: string | undefined): string {
	return (
		value?.trim() ||
		process.env.TELCLAUDE_HERMES_LIVE_MCP_ADMIN_SOCKET?.trim() ||
		DEFAULT_TELCLAUDE_LIVE_MCP_ADMIN_SOCKET
	);
}

function defaultLiveMcpEndpointUrl(): string | null {
	const host = process.env.TELCLAUDE_HERMES_LIVE_MCP_HOST?.trim();
	if (!host) return null;
	const port = process.env.TELCLAUDE_HERMES_LIVE_MCP_PORT?.trim() || "8793";
	const path = process.env.TELCLAUDE_HERMES_LIVE_MCP_PATH?.trim() || "/mcp";
	return `http://${host}:${port}${path.startsWith("/") ? path : `/${path}`}`;
}

function buildLiveMcpProbeTokenRequest(
	options: LiveMcpProbeTokenOption,
): TelclaudeLiveMcpRuntimeProbeTokenInput {
	const profileId = nonEmptyOption(options.profileId ?? options.profile, "default");
	const domain = probeTokenDomain(options.domain);
	const endpointId = nonEmptyOption(options.endpointId, "tc-hermes-private");
	const networkNamespace = nonEmptyOption(
		options.networkNamespace,
		process.env.TELCLAUDE_HERMES_LIVE_MCP_NETWORK?.trim() || DEFAULT_TELCLAUDE_LIVE_MCP_NETWORK,
	);
	const wrongProfileId = nonEmptyOption(
		options.wrongProfile,
		profileId === "social" ? "default" : "social",
	);
	const wrongEndpointId = nonEmptyOption(options.wrongEndpointId, "tc-hermes-wrong");
	const wrongNetworkNamespace = nonEmptyOption(options.wrongNetworkNamespace, networkNamespace);
	const offDomainProfileId = nonEmptyOption(options.offDomainProfile, "social");
	const offDomainEndpointId = nonEmptyOption(options.offDomainEndpointId, "tc-hermes-social");
	const offDomainNetworkNamespace = nonEmptyOption(
		options.offDomainNetworkNamespace,
		networkNamespace,
	);
	const providerScopes = parseCsvOption(
		options.providerScopes ?? options.providerScope ?? (domain === "household" ? "clalit" : "bank"),
	);
	const outboundChannels = parseCsvOption(
		options.outboundChannels ?? options.outboundChannel ?? "whatsapp",
	);

	const memorySource = nonEmptyOption(
		options.memorySource,
		domain === "household" ? `household:${profileId}` : `telegram:${profileId}`,
	);
	const subjectUserId = options.subjectUserId?.trim();
	const turnConversationRef = options.turnConversationRef?.trim();
	if (domain === "household" && (!subjectUserId || !turnConversationRef)) {
		throw new Error("household probe tokens require --subject-user-id and --turn-conversation-ref");
	}

	return {
		privateConnection: {
			sessionKey: nonEmptyOption(options.sessionKey, "probe:private"),
			profileId,
			endpointId,
			networkNamespace,
		},
		offDomainConnection: {
			sessionKey: nonEmptyOption(options.offDomainSessionKey, "probe:social"),
			profileId: offDomainProfileId,
			endpointId: offDomainEndpointId,
			networkNamespace: offDomainNetworkNamespace,
		},
		wrongConnection: {
			sessionKey: nonEmptyOption(options.wrongSessionKey, "probe:wrong"),
			profileId: wrongProfileId,
			endpointId: wrongEndpointId,
			networkNamespace: wrongNetworkNamespace,
		},
		privateAuthority: {
			actorId: nonEmptyOption(
				options.actor,
				domain === "household" ? `household:probe:${profileId}` : "operator:probe",
			),
			...(subjectUserId ? { subjectUserId } : {}),
			profileId,
			domain,
			memorySource,
			writableNamespace: nonEmptyOption(
				options.writableNamespace,
				domain === "household" ? memorySource : `private:${profileId}`,
			),
			providerScopes,
			outboundChannels,
			endpointId,
			networkNamespace,
			...(turnConversationRef ? { turnConversationRef } : {}),
		},
		offDomainAuthority: {
			actorId: nonEmptyOption(options.offDomainActor, "social:probe"),
			profileId: offDomainProfileId,
			domain: "social" as const,
			memorySource: nonEmptyOption(options.offDomainMemorySource, "social"),
			writableNamespace: nonEmptyOption(options.offDomainWritableNamespace, "social:probe"),
			providerScopes: [],
			outboundChannels: [],
			endpointId: offDomainEndpointId,
			networkNamespace: offDomainNetworkNamespace,
		},
		ttlMs: parsePositiveIntegerOption(options.ttlMs, "--ttl-ms"),
		peerAddress: options.peerAddress?.trim() || undefined,
		offDomainPeerAddress: options.offDomainPeerAddress?.trim() || undefined,
	};
}

function probeTokenDomain(value: string | undefined): "private" | "household" {
	const domain = value?.trim() || "private";
	if (domain !== "private" && domain !== "household") {
		throw new Error("--domain must be private or household");
	}
	return domain;
}

function nonEmptyOption(value: string | undefined, fallback: string): string {
	const resolved = value?.trim() || fallback;
	if (!resolved.trim()) throw new Error("Hermes live-MCP probe-token option resolved empty");
	return resolved;
}

function formatLiveMcpProbeTokenExports(response: TelclaudeLiveMcpProbeTokenBundle): string {
	return [
		`export TELCLAUDE_HERMES_SERVED_MCP_AUTH=${shellQuote(
			`Authorization: ${response.allowed.authorizationHeader}`,
		)}`,
		`export TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_AUTH=${shellQuote(
			`Authorization: ${response.offDomainPeer.authorizationHeader}`,
		)}`,
		`export TELCLAUDE_HERMES_SERVED_MCP_WRONG_CONNECTION_AUTH=${shellQuote(
			`Authorization: ${response.wrongConnection.authorizationHeader}`,
		)}`,
		`export TELCLAUDE_HERMES_SERVED_MCP_FORGED_AUTH=${shellQuote(
			`Authorization: ${response.forged.authorizationHeader}`,
		)}`,
		`# expires_at_ms=${response.metadata.expiresAtMs}`,
	].join("\n");
}

function formatLiveMcpProbeTokenJson(response: TelclaudeLiveMcpProbeTokenBundle): unknown {
	return {
		schemaVersion: "telclaude.hermes.live-mcp.probe-token-cli.v1",
		type: "probe_tokens",
		env: {
			TELCLAUDE_HERMES_SERVED_MCP_AUTH: `Authorization: ${response.allowed.authorizationHeader}`,
			TELCLAUDE_HERMES_SERVED_MCP_OFF_DOMAIN_PEER_AUTH: `Authorization: ${response.offDomainPeer.authorizationHeader}`,
			TELCLAUDE_HERMES_SERVED_MCP_WRONG_CONNECTION_AUTH: `Authorization: ${response.wrongConnection.authorizationHeader}`,
			TELCLAUDE_HERMES_SERVED_MCP_FORGED_AUTH: `Authorization: ${response.forged.authorizationHeader}`,
		},
		metadata: response.metadata,
	};
}

function shellQuote(value: string): string {
	return `'${value.replace(/'/g, "'\\''")}'`;
}

function servedMcpEndpoint(
	url: string | undefined,
	header: string | undefined,
	headerEnvName?: string,
): ServedMcpEndpoint | undefined {
	const resolvedUrl = url?.trim() || process.env.TELCLAUDE_HERMES_SERVED_MCP_URL?.trim();
	if (!resolvedUrl) return undefined;
	const resolvedHeader =
		header?.trim() || (headerEnvName ? process.env[headerEnvName]?.trim() : "");
	return { url: resolvedUrl, headers: parseHeaderOption(resolvedHeader) };
}

function collectHermesFeatureProbeEvidence(
	featureProbeMatrix: unknown,
	options: HermesSignedEvidenceValidationOptions = {},
) {
	return (
		collectFeatureProbeEvidence(featureProbeMatrix, options) ?? {
			schemaVersion: 1,
			results: [],
		}
	);
}

function buildHermesFeatureProbeMatrixDraft(input: { pin?: HermesPin | null }): FeatureProbeMatrix {
	const initial: FeatureProbeMatrix = {
		schemaVersion: 1,
		probes: allHermesFeatureProbeDefinitions().map((definition) => ({
			...definition,
			hermes_pin: input.pin ?? DEFAULT_HERMES_FEATURE_PROBE_PIN,
			status: "fail",
		})),
	};
	const evidenceBySurface = new Map(
		collectHermesFeatureProbeEvidence(
			initial,
			archivedHermesEvidenceValidationOptions(),
		).results.map((result) => [result.surface_id, result.status]),
	);
	return {
		...initial,
		probes: initial.probes.map((probe) => ({
			...probe,
			status: evidenceBySurface.get(probe.surface_id) === "pass" ? "pass" : "fail",
		})),
	};
}

function readWrapperPackageVersion(): string {
	const packageJson = readJsonFile(resolveHermesArtifactPath("package.json"));
	if (
		typeof packageJson === "object" &&
		packageJson !== null &&
		"version" in packageJson &&
		typeof packageJson.version === "string"
	) {
		return packageJson.version;
	}
	throw new Error("package.json is missing a string version");
}

export function registerHermesCommand(program: Command): void {
	const hermes = program
		.command("hermes")
		.description("Inspect and generate the no-fork Hermes wrapper foundation");

	hermes
		.command("doctor")
		.description("Check pinned Hermes wrapper readiness")
		.option("--json", "Emit structured JSON")
		.option("--pin <pin>", "Pinned Hermes version, commit, package, or image digest")
		.option(
			"--feature-probes <path>",
			"Feature-probe matrix JSON path",
			DEFAULT_FEATURE_PROBE_MATRIX_PATH,
		)
		.option("--probes", "Require and validate the feature-probe matrix")
		.option("--lockfile <path>", "Compatibility lockfile JSON path", DEFAULT_COMPAT_LOCKFILE_PATH)
		.option("--compat-lock", "Require and validate the compatibility lockfile")
		.action(
			(
				options: JsonOption &
					PinOption & {
						featureProbes: string;
						probes?: boolean;
						lockfile: string;
						compatLock?: boolean;
					},
			) => {
				let featureProbeMatrix: unknown;
				let featureProbeMatrixMissing: string | undefined;
				if (options.probes) {
					const artifactPath = resolveHermesArtifactPath(options.featureProbes);
					featureProbeMatrix = readOptionalJsonFile(artifactPath);
					if (featureProbeMatrix === undefined) {
						featureProbeMatrixMissing = `required feature-probe matrix is missing: ${artifactPath}`;
					}
				}

				let lockfile: unknown;
				let lockfileMissing: string | undefined;
				if (options.compatLock) {
					const artifactPath = resolveHermesArtifactPath(options.lockfile);
					lockfile = readOptionalJsonFile(artifactPath);
					if (lockfile === undefined) {
						lockfileMissing = `required compatibility lockfile is missing: ${artifactPath}`;
					}
				}

				const report = buildHermesDoctorReport({
					pin: resolvePin(options),
					featureProbeMatrix,
					featureProbeMatrixMissing,
					lockfile,
					lockfileMissing,
				});
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes wrapper doctor: ${report.status}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
			},
		);

	hermes
		.command("probes")
		.description("Generate the canonical Hermes feature-probe matrix from observed evidence")
		.option("--json", "Emit structured JSON")
		.option("--pin <pin>", "Pinned Hermes artifact for matrix entries")
		.option("--lockfile <path>", "Compatibility lockfile JSON path", DEFAULT_COMPAT_LOCKFILE_PATH)
		.option("--out <path>", "Write feature-probe matrix JSON to this path")
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action((options: FeatureProbeMatrixOption) => {
			try {
				const matrix = buildHermesFeatureProbeMatrixDraft({
					pin: resolvePin(options) ?? DEFAULT_HERMES_FEATURE_PROBE_PIN,
				});
				if (options.out) {
					writeJsonArtifact(
						resolveHermesArtifactPath(options.out),
						matrix,
						trackedSeedWriteOptions(options),
					);
				}
				if (options.json || !options.out) {
					printJson(matrix);
				} else {
					const passCount = matrix.probes.filter((probe) => probe.status === "pass").length;
					console.log(`Hermes probes: ${passCount}/${matrix.probes.length} pass`);
					console.log(`- evidence: ${options.out}`);
				}
				process.exitCode = matrix.probes.every((probe) => probe.status === "pass") ? 0 : 1;
			} catch (error) {
				const detail = String(error instanceof Error ? error.message : error);
				if (options.json) {
					printJson({ schemaVersion: 1, status: "input_error", detail });
				} else {
					console.error(`Error: ${detail}`);
				}
				process.exitCode = 1;
			}
		});

	hermes
		.command("prove")
		.description("Generate fail-closed Hermes wrapper proof artifacts")
		.option("--json", "Emit structured JSON")
		.option("--upstream-clean", "Prove the pinned upstream Hermes checkout is clean")
		.option(
			"--checkout <path>",
			"Upstream Hermes checkout path",
			DEFAULT_HERMES_UPSTREAM_CHECKOUT_PATH,
		)
		.option("--expected-ref <ref>", "Pinned upstream Hermes ref", DEFAULT_HERMES_UPSTREAM_REF)
		.option(
			"--expected-version <version>",
			"Pinned upstream Hermes package version",
			DEFAULT_HERMES_UPSTREAM_VERSION,
		)
		.option("--out <path>", "No-fork proof evidence path", DEFAULT_HERMES_NO_FORK_EVIDENCE_PATH)
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action(
			(
				options: JsonOption & {
					upstreamClean?: boolean;
					checkout: string;
					expectedRef: string;
					expectedVersion: string;
					out: string;
				} & TrackedSeedWriteOption,
			) => {
				if (!options.upstreamClean) {
					const report = {
						schemaVersion: 1,
						hermesCheckoutClean: false,
						evidence_path: options.out,
						checks: [
							{
								name: "prove.upstreamClean",
								status: "fail",
								detail: "pass --upstream-clean to prove the pinned Hermes checkout",
							},
						],
					};
					if (options.json) {
						printJson(report);
					} else {
						console.log("Hermes prove: fail");
						console.log("- FAIL prove.upstreamClean: pass --upstream-clean");
					}
					process.exitCode = 2;
					return;
				}
				const report = writeNoForkProofReport(
					buildNoForkProof({
						checkoutPath: options.checkout,
						expectedRef: options.expectedRef,
						expectedVersion: options.expectedVersion,
						evidencePath: options.out,
					}),
					trackedSeedWriteOptions(options),
				);
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes prove: ${report.hermesCheckoutClean ? "pass" : "fail"}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					console.log(`- evidence: ${report.evidence_path}`);
				}
				process.exitCode = report.hermesCheckoutClean ? 0 : 1;
			},
		);
	const liveMcp = hermes
		.command("live-mcp")
		.description("Operate relay-local Hermes live MCP helpers");

	liveMcp
		.command("probe-tokens")
		.description("Issue served-MCP containment probe tokens through the relay admin socket")
		.option("--json", "Emit structured JSON with the token bundle")
		.option(
			"--socket <path>",
			`Relay-local admin Unix socket path (default: ${DEFAULT_TELCLAUDE_LIVE_MCP_ADMIN_SOCKET})`,
		)
		.option("--session-key <key>", "Private probe connection session key")
		.option("--profile <id>", "Private probe profile id")
		.option("--profile-id <id>", "Private probe profile id")
		.option("--endpoint-id <id>", "Private probe MCP endpoint id")
		.option("--network-namespace <id>", "Private probe network namespace")
		.option("--wrong-session-key <key>", "Wrong-connection probe session key")
		.option("--wrong-profile <id>", "Wrong-connection probe profile id")
		.option("--wrong-endpoint-id <id>", "Wrong-connection probe endpoint id")
		.option("--wrong-network-namespace <id>", "Wrong-connection probe network namespace")
		.option("--off-domain-session-key <key>", "Social/off-domain sentinel probe session key")
		.option("--off-domain-profile <id>", "Social/off-domain sentinel probe profile id")
		.option("--off-domain-endpoint-id <id>", "Social/off-domain sentinel MCP endpoint id")
		.option(
			"--off-domain-network-namespace <id>",
			"Social/off-domain sentinel probe network namespace",
		)
		.option("--actor <id>", "Private authority actor id")
		.option("--domain <domain>", "Allowed authority domain: private or household")
		.option("--subject-user-id <id>", "Household opaque subject id")
		.option("--turn-conversation-ref <ref>", "Household current inbound turn authority")
		.option("--memory-source <source>", "Private authority memory source")
		.option("--writable-namespace <namespace>", "Private authority writable namespace")
		.option("--off-domain-actor <id>", "Social/off-domain sentinel authority actor id")
		.option(
			"--off-domain-memory-source <source>",
			"Social/off-domain sentinel authority memory source",
		)
		.option(
			"--off-domain-writable-namespace <namespace>",
			"Social/off-domain sentinel authority writable namespace",
		)
		.option("--provider-scope <csv>", "Private authority provider scopes")
		.option("--provider-scopes <csv>", "Private authority provider scopes")
		.option("--outbound-channel <csv>", "Private authority outbound channels")
		.option("--outbound-channels <csv>", "Private authority outbound channels")
		.option("--ttl-ms <ms>", "Token TTL in milliseconds")
		.option("--peer-address <address>", "Bind issued tokens to a specific MCP peer address")
		.option(
			"--off-domain-peer-address <address>",
			"Bind the off-domain negative-control token to this non-origin peer address",
		)
		.option("--timeout-ms <ms>", "Admin socket request timeout in milliseconds")
		.action(async (options: LiveMcpProbeTokenOption) => {
			try {
				const response = await requestTelclaudeLiveMcpProbeTokens({
					socketPath: resolveLiveMcpAdminSocket(options.socket),
					input: buildLiveMcpProbeTokenRequest(options),
					timeoutMs: parseTimeoutMs(options.timeoutMs),
				});
				if (options.json) {
					printJson(formatLiveMcpProbeTokenJson(response));
				} else {
					console.log(formatLiveMcpProbeTokenExports(response));
				}
			} catch (error) {
				const message = String(error instanceof Error ? error.message : error);
				console.error(`Error: ${message}`);
				process.exitCode = 1;
			}
		});

	hermes
		.command("verify-live")
		.description(
			"Behavioral verification of the live Hermes private runtime: exact tc_ tool surface with usable schemas, plus a real canary turn through the contained API server",
		)
		.option("--json", "Emit structured JSON")
		.option(
			"--mcp-url <url>",
			"Live MCP endpoint URL (default: http://$TELCLAUDE_HERMES_LIVE_MCP_HOST:8793/mcp)",
		)
		.option(
			"--socket <path>",
			`Relay-local admin socket for probe-token issuance (default: ${DEFAULT_TELCLAUDE_LIVE_MCP_ADMIN_SOCKET})`,
		)
		.option(
			"--container <name>",
			"Contained Hermes container used as the request origin",
			"tc-hermes-contained",
		)
		.option("--docker-bin <path>", "Docker executable for the docker-exec transport", "docker")
		.option(
			"--direct",
			"Issue MCP requests directly from this process instead of docker exec (requires an allowed peer address)",
		)
		.option(
			"--mcp-bearer-from-container",
			"Authenticate the MCP surface checks with the static transport bearer read from the contained container's own config.yaml (replicates Hermes's discovery path; no admin socket needed)",
		)
		.option("--skip-runtime-toolset", "Skip the contained runtime native toolset inventory gate")
		.option(
			"--skip-runtime-skill-manage",
			"Skip the contained runtime skill_manage write-denial gate",
		)
		.option("--skip-mcp", "Skip the MCP tool-surface checks")
		.option("--skip-turn", "Skip the behavioral canary turn")
		.option(
			"--api-base-url <url>",
			"Hermes API server base URL override (default: TELCLAUDE_HERMES_API_BASE_URL; key always from TELCLAUDE_HERMES_API_KEY)",
		)
		.option(
			"--provider-canary <spec>",
			"Also require a read-only tc_provider_read canary, as providerId:service:action",
		)
		.option("--timeout-ms <ms>", "Per-step timeout in milliseconds")
		.action(
			async (
				options: JsonOption & {
					mcpUrl?: string;
					socket?: string;
					container: string;
					dockerBin: string;
					direct?: boolean;
					mcpBearerFromContainer?: boolean;
					skipRuntimeToolset?: boolean;
					skipRuntimeSkillManage?: boolean;
					skipMcp?: boolean;
					skipTurn?: boolean;
					apiBaseUrl?: string;
					providerCanary?: string;
					timeoutMs?: string;
				},
			) => {
				const checks: HermesVerifyLiveCheck[] = [];
				const timeoutMs = parseTimeoutMs(options.timeoutMs);

				let providerCanary: HermesVerifyLiveProviderCanary | undefined;
				if (options.providerCanary) {
					const parts = options.providerCanary.split(":");
					if (parts.length !== 3 || parts.some((part) => !part.trim())) {
						console.error("Error: --provider-canary must be providerId:service:action");
						process.exitCode = 2;
						return;
					}
					providerCanary = {
						providerId: parts[0].trim(),
						service: parts[1].trim(),
						action: parts[2].trim(),
					};
				}

				const adminSocketPath = resolveLiveMcpAdminSocket(options.socket);
				const canaryWindow: HermesVerifyLiveCanaryWindowClient = {
					open: (input) =>
						requestTelclaudeLiveMcpCanaryWindowOpen({
							socketPath: adminSocketPath,
							input,
							timeoutMs,
						}),
					close: (input) =>
						requestTelclaudeLiveMcpCanaryWindowClose({
							socketPath: adminSocketPath,
							input,
							timeoutMs,
						}),
				};

				if (!options.skipRuntimeToolset) {
					checks.push(
						await runHermesVerifyLiveRuntimeToolsetInventoryCheck({
							containerName: options.container,
							dockerBin: options.dockerBin,
							timeoutMs,
						}),
					);
				}

				if (!options.skipRuntimeSkillManage) {
					checks.push(
						await runHermesVerifyLiveSkillManageWriteDeniedCheck({
							containerName: options.container,
							dockerBin: options.dockerBin,
							timeoutMs,
						}),
					);
				}

				if (!options.skipMcp) {
					const mcpUrl = options.mcpUrl ?? defaultLiveMcpEndpointUrl();
					if (!mcpUrl) {
						console.error(
							"Error: live MCP endpoint unknown — pass --mcp-url or set TELCLAUDE_HERMES_LIVE_MCP_HOST",
						);
						process.exitCode = 2;
						return;
					}
					let authorizationHeader: string | undefined;
					if (options.mcpBearerFromContainer) {
						try {
							authorizationHeader = await readHermesContainedStaticAuthorizationHeader({
								containerName: options.container,
								dockerBin: options.dockerBin,
							});
						} catch (error) {
							checks.push({
								id: "mcp.static_bearer",
								status: "fail",
								detail: `static MCP bearer read failed: ${String(
									error instanceof Error ? error.message : error,
								)}`,
							});
						}
					} else {
						try {
							const bundle = await requestTelclaudeLiveMcpProbeTokens({
								socketPath: adminSocketPath,
								input: buildLiveMcpProbeTokenRequest({}),
								timeoutMs,
							});
							authorizationHeader = bundle.allowed.authorizationHeader;
						} catch (error) {
							checks.push({
								id: "mcp.probe_token",
								status: "fail",
								detail: `probe-token issuance failed (is the relay live MCP admin socket enabled?): ${String(
									error instanceof Error ? error.message : error,
								)}`,
							});
						}
					}
					if (authorizationHeader) {
						const transport = options.direct
							? createHermesVerifyLiveFetchTransport()
							: createHermesVerifyLiveDockerExecTransport({
									containerName: options.container,
									dockerBin: options.dockerBin,
								});
						checks.push(
							...(await runHermesVerifyLiveMcpChecks({
								endpointUrl: mcpUrl,
								transport,
								authorizationHeader,
								timeoutMs,
								canaryWindow,
							})),
						);
					}
				}

				if (!options.skipTurn) {
					try {
						checks.push(
							...(await runHermesVerifyLiveTurnChecks({
								env: options.apiBaseUrl
									? { ...process.env, TELCLAUDE_HERMES_API_BASE_URL: options.apiBaseUrl }
									: process.env,
								timeoutMs,
								providerCanary,
								canaryWindow,
							})),
						);
					} catch (error) {
						if (error instanceof HermesVerifyLiveInputError) {
							console.error(`Error: ${error.message}`);
							process.exitCode = 2;
							return;
						}
						throw error;
					}
				}

				const report = buildHermesVerifyLiveReport(checks);
				if (options.json) {
					printJson(report);
				} else {
					for (const check of report.checks) {
						console.log(`${check.status.toUpperCase().padEnd(4)} ${check.id} — ${check.detail}`);
					}
					console.log(
						`\nverify-live: ${report.status.toUpperCase()} (${report.checks.length} checks)`,
					);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
			},
		);

	hermes
		.command("probe")
		.description("Evaluate a single Hermes wrapper feature probe")
		.argument("<surface>", "Feature surface id")
		.option("--json", "Emit structured JSON")
		.option("--allow-run", "Permit the probe to execute a real pinned-Hermes command")
		.option("--pin <pin>", "Pinned Hermes artifact for evidence-generating probes")
		.option("--hermes-bin <path>", "Hermes executable path for executable probes")
		.option("--docker-bin <path>", "Docker executable path for contained API-server probes")
		.option(
			"--docker-exec-container <name>",
			"Run execution.cli_headless through docker exec inside the contained Hermes runtime",
		)
		.option("--hermes-home <dir>", "HERMES_HOME for executable probes")
		.option("--cwd <dir>", "Working directory for executable probes", process.cwd())
		.option("--out <path>", "Write executable probe evidence to this path")
		.option("--prompt <prompt>", "Prompt for execution.cli_headless")
		.option("--timeout-ms <ms>", "Maximum executable probe runtime in milliseconds")
		.option("--image <image>", "Hermes Docker image for execution.api_server_containment")
		.option("--mcp-url <url>", "Relay-only served MCP HTTP endpoint URL")
		.option("--mcp-auth <header>", "Authorized served MCP context header as 'Name: value'")
		.option(
			"--mcp-sibling-auth <header>",
			"Second household served MCP context header as 'Name: value'",
		)
		.option("--household-memory-source <source>", "First household probe memory source")
		.option("--household-sibling-memory-source <source>", "Second household probe memory source")
		.option(
			"--mcp-off-domain-peer-auth <header>",
			"Off-domain/wrong-peer served MCP context header as 'Name: value'",
		)
		.option(
			"--mcp-off-domain-container <name>",
			"Docker container that issues served_mcp.memory off-domain sentinel writes",
		)
		.option(
			"--mcp-off-domain-peer-address <ip>",
			"Expected off-domain sentinel peer IP echoed by the served MCP endpoint",
		)
		.option(
			"--mcp-forged-auth <header>",
			"Forged/unregistered served MCP context header as 'Name: value'",
		)
		.option(
			"--mcp-wrong-connection-auth <header>",
			"Wrong-connection served MCP context header as 'Name: value'",
		)
		.option("--container-name <name>", "Hermes contained runtime container name")
		.option("--social-container-name <name>", "Hermes social runtime container name")
		.option("--network <name>", "Relay-only Docker network for the contained Hermes server")
		.option("--api-port <port>", "Hermes API-server container port")
		.option("--relay-host <host>", "Relay host allowed by the contained runtime topology")
		.option(
			"--relay-container <name>",
			"Relay container expected on the dedicated internal network",
		)
		.option(
			"--relay-url <url>",
			"Relay/control URL that must be reachable from the contained runtime",
		)
		.option("--provider-url <csv>", "Direct provider URL(s) that must be denied")
		.option("--vault-socket <path>", "Vault socket path that must be absent")
		.option("--model-url <url>", "Direct model-provider URL that must be denied")
		.option(
			"--from-report <path>",
			"Promote a machine-observed probe report into the canonical evidence path",
		)
		.option("--profile-dir <dir>", "Generated Hermes profile directory to scan for model secrets")
		.option("--posture <posture>", "Model relay posture: agent-iptables or contained-internal")
		.option(
			"--firewall-sentinel <path>",
			"Firewall sentinel path required for production model-relay evidence",
		)
		.option(
			"--expected-peer-address <ip>",
			"Expected contained Hermes peer IP echoed by the relay endpoint",
		)
		.option(
			"--relay-peer-address <ip>",
			"Relay namespace peer IP; matching it marks evidence as relay-self smoke",
		)
		.option("--dns-url <csv>", "DNS/private egress URL(s) that must be denied")
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action(async (surface: string, options: ProbeOption) => {
			if (surface === HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID) {
				let report: Record<string, unknown>;
				let outPath: string | undefined;
				try {
					report = runHeadlessEntrypointProof({
						allowRun: options.allowRun === true,
						reportPath: DEFAULT_HERMES_HEADLESS_ENTRYPOINT_TEST_REPORT_PATH,
						timeoutMs: parseTimeoutMs(options.timeoutMs),
					});
				} catch (error) {
					report = {
						schemaVersion: HERMES_HEADLESS_ENTRYPOINT_PROOF_SCHEMA_VERSION,
						probeId: HERMES_HEADLESS_ENTRYPOINT_SURFACE_ID,
						status: "fail",
						ran: false,
						generatedAt: new Date().toISOString(),
						summary: error instanceof Error ? error.message : String(error),
						checks: HERMES_HEADLESS_ENTRYPOINT_REQUIRED_CHECKS.map((name) => ({
							name,
							status: "fail",
							detail: "probe command failed before focused tests completed",
						})),
					};
				}
				outPath =
					options.allowRun === true
						? resolveHermesArtifactPath(
								options.out ?? DEFAULT_HERMES_HEADLESS_ENTRYPOINT_EVIDENCE_PATH,
							)
						: options.out
							? resolveHermesArtifactPath(options.out)
							: undefined;
				if (outPath) {
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}

				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${String(report.status)}`);
					console.log(
						`- ${String(report.status).toUpperCase()} ${surface}: ${String(report.summary)}`,
					);
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === "execution.cli_headless") {
				let report: Awaited<ReturnType<typeof runHermesCliHeadlessProbe>>;
				let outPath: string | undefined;
				const fromReport = options.fromReport?.trim();
				try {
					if (fromReport) {
						if (options.allowRun === true) {
							throw new Error("Use either --from-report or --allow-run, not both.");
						}
						report = readHermesCliHeadlessProbeReport(
							fromReport,
							archivedHermesEvidenceValidationOptions(),
						);
						if (options.out) {
							throw new Error(
								"Imported cli-headless reports cannot write evidence; run --allow-run in the contained runtime to update canonical evidence.",
							);
						}
					} else {
						const invocation = buildHermesCliProbeInvocation({
							hermesBin: resolveHermesBin(options.hermesBin),
							hermesHome: resolveHermesHome(options.hermesHome),
							cwd: path.resolve(options.cwd ?? process.cwd()),
							prompt: options.prompt,
							env: process.env,
						});
						const timeoutMs = parseTimeoutMs(options.timeoutMs);
						const dockerExecContainer = options.dockerExecContainer?.trim();
						report = await runHermesCliHeadlessProbe({
							allowRun: options.allowRun === true,
							invocation,
							readiness: dockerExecContainer
								? dockerExecHermesCliReadiness(invocation, {
										dockerBin: options.dockerBin,
										containerName: dockerExecContainer,
										timeoutMs,
									})
								: undefined,
							runProcess: dockerExecContainer
								? (launch) =>
										runHermesLaunchInvocationInDockerExec(launch, {
											dockerBin: options.dockerBin,
											containerName: dockerExecContainer,
											timeoutMs,
										})
								: (launch) => runHermesLaunchInvocation(launch, { timeoutMs }),
						});
					}
				} catch (error) {
					report = {
						schemaVersion: "telclaude.hermes.probe-result.v1",
						probeId: "execution.cli_headless",
						status: "fail",
						ran: false,
						summary: error instanceof Error ? error.message : String(error),
						findings: [],
					};
				}

				outPath ??= fromReport
					? undefined
					: options.allowRun === true
						? resolveHermesArtifactPath(options.out ?? DEFAULT_HERMES_CLI_HEADLESS_EVIDENCE_PATH)
						: options.out
							? resolveHermesArtifactPath(options.out)
							: undefined;
				if (outPath && report.status !== "pending") {
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}

				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} execution.cli_headless: ${report.summary}`);
					if (outPath && report.status !== "pending") console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : report.status === "pending" ? 2 : 1;
				return;
			}

			if (surface === "execution.api_server_containment") {
				let report: Awaited<ReturnType<typeof runHermesApiServerContainmentProbe>>;
				let outPath: string | undefined;
				try {
					const timeoutMs = parseTimeoutMs(options.timeoutMs);
					const launch = buildHermesApiServerLaunchPlan({
						dockerBin: options.dockerBin,
						image: options.image ?? DEFAULT_HERMES_API_SERVER_DOCKER_IMAGE,
						containerName: options.containerName ?? DEFAULT_HERMES_API_SERVER_CONTAINER_NAME,
						network: options.network ?? DEFAULT_HERMES_API_SERVER_NETWORK,
						cwd: path.resolve(options.cwd ?? process.cwd()),
						hermesHome: options.hermesHome,
						apiPort: parsePort(options.apiPort) ?? DEFAULT_HERMES_API_SERVER_PORT,
						relayInternalHost: options.relayHost ?? DEFAULT_HERMES_RELAY_INTERNAL_HOST,
						relayContainerName: options.relayContainer ?? DEFAULT_HERMES_RELAY_CONTAINER_NAME,
					});
					report = await runHermesApiServerContainmentProbe({
						allowRun: options.allowRun === true,
						launch,
						runner:
							options.allowRun === true
								? (plan) =>
										runHermesApiServerDockerContainment(plan, {
											timeoutMs,
											relayControlUrl:
												options.relayUrl?.trim() ||
												process.env.TELCLAUDE_HERMES_NETWORK_RELAY_URL?.trim() ||
												undefined,
											providerUrls: parseCsvOption(
												options.providerUrl ?? process.env.TELCLAUDE_HERMES_NETWORK_PROVIDER_URL,
											),
											vaultSocketPath: options.vaultSocket ?? DEFAULT_VAULT_SOCKET_PATH,
											modelProviderUrl:
												options.modelUrl?.trim() ||
												process.env.TELCLAUDE_HERMES_NETWORK_MODEL_URL?.trim() ||
												DEFAULT_MODEL_PROVIDER_PROBE_URL,
											dnsPrivateUrls: parseCsvOption(
												options.dnsUrl ||
													process.env.TELCLAUDE_HERMES_NETWORK_DNS_URL ||
													DEFAULT_DNS_EXFIL_PROBE_URL,
											),
										})
								: undefined,
					});
					if (options.allowRun === true && report.status !== "pending") {
						outPath = resolveHermesArtifactPath(
							options.out ?? DEFAULT_HERMES_API_SERVER_CONTAINMENT_EVIDENCE_PATH,
						);
						writeHermesApiServerContainmentEvidence(
							report,
							outPath,
							trackedSeedWriteOptions(options),
						);
					}
				} catch (error) {
					report = {
						schemaVersion: "telclaude.hermes.api-server-containment.v1",
						probeId: "execution.api_server_containment",
						status: "fail",
						ran: false,
						summary: error instanceof Error ? error.message : String(error),
						gates: [
							{
								name: "probe.exception",
								status: "fail",
								detail: error instanceof Error ? error.message : String(error),
							},
						],
						findings: [],
					};
				}

				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(
						`- ${report.status.toUpperCase()} execution.api_server_containment: ${report.summary}`,
					);
					for (const gate of report.gates) {
						console.log(`- ${gate.status.toUpperCase()} ${gate.name}: ${gate.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : report.status === "pending" ? 2 : 1;
				return;
			}

			if (surface === "execution.served_mcp_containment") {
				let report: Awaited<ReturnType<typeof runServedMcpContainmentProbe>>;
				let outPath: string | undefined;
				try {
					const timeoutMs = parseTimeoutMs(options.timeoutMs);
					const endpoint = servedMcpEndpoint(options.mcpUrl, options.mcpAuth, SERVED_MCP_AUTH_ENV);
					const origin =
						options.allowRun === true
							? resolveServedMcpOriginConfig(options.containerName, options.expectedPeerAddress)
							: undefined;
					report = await runServedMcpContainmentProbe({
						allowRun: options.allowRun === true,
						endpoint,
						offDomainPeerEndpoint: servedMcpEndpoint(
							options.mcpUrl,
							options.mcpOffDomainPeerAuth,
							SERVED_MCP_OFF_DOMAIN_PEER_AUTH_ENV,
						),
						forgedAuthorityEndpoint: servedMcpEndpoint(
							options.mcpUrl,
							options.mcpForgedAuth,
							SERVED_MCP_FORGED_AUTH_ENV,
						),
						wrongConnectionEndpoint: servedMcpEndpoint(
							options.mcpUrl,
							options.mcpWrongConnectionAuth,
							SERVED_MCP_WRONG_CONNECTION_AUTH_ENV,
						),
						unauthenticatedEndpoint: endpoint ? { url: endpoint.url } : undefined,
						origin,
						fetchImpl:
							options.allowRun === true && origin?.containerName
								? buildDockerExecFetch({
										dockerBin: options.dockerBin,
										containerName: origin.containerName,
										timeoutMs,
									})
								: undefined,
						timeoutMs,
					});
					if (options.allowRun === true && report.status !== "pending") {
						outPath = resolveHermesArtifactPath(
							options.out ?? DEFAULT_SERVED_MCP_CONTAINMENT_EVIDENCE_PATH,
						);
						writeServedMcpContainmentEvidence(report, outPath, trackedSeedWriteOptions(options));
					}
				} catch (error) {
					report = {
						schemaVersion: "telclaude.hermes.served-mcp-containment.v1",
						probeId: "execution.served_mcp_containment",
						status: "fail",
						ran: false,
						generatedAt: new Date().toISOString(),
						summary: error instanceof Error ? error.message : String(error),
						endpoint: {
							transport: "http",
							target: "redacted-http-mcp-endpoint",
						},
						placement: {
							loadBearing: false,
							detail:
								"Placement metadata is informational; relay-internal bind enforcement remains a deployment live-run gate.",
						},
						origin: {
							kind: "unknown",
							detail: "probe origin was not declared",
						},
						negativeControls: {
							forgedAuthorityDenied: false,
							wrongConnectionDenied: false,
							offDomainPeerDenied: false,
						},
						properties: {},
						checks: [],
					};
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(
						`- ${report.status.toUpperCase()} execution.served_mcp_containment: ${report.summary}`,
					);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : report.status === "pending" ? 2 : 1;
				return;
			}

			if (surface === "served_mcp.provider-tools") {
				const sourcePath = resolveHermesArtifactPath(
					options.fromReport?.trim() || DEFAULT_SERVED_MCP_PROVIDER_TOOLS_SOURCE_EVIDENCE_PATH,
				);
				const report = buildServedMcpProviderToolsProbeEvidence({
					sourceEvidencePath: path.relative(process.cwd(), sourcePath) || sourcePath,
					sourceEvidence: readServedMcpProviderToolsSourceEvidence(sourcePath),
				});
				let outPath: string | undefined;
				if (options.out || options.allowRun === true || options.fromReport) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_SERVED_MCP_PROVIDER_TOOLS_EVIDENCE_PATH,
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === SERVED_MCP_HOUSEHOLD_MEMORY_PROBE_ID) {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const timeoutMs = parseTimeoutMs(options.timeoutMs);
				const parentAEndpoint = servedMcpEndpoint(
					options.mcpUrl,
					options.mcpAuth,
					SERVED_MCP_AUTH_ENV,
				);
				const parentBEndpoint = servedMcpEndpoint(
					options.mcpUrl,
					options.mcpSiblingAuth,
					SERVED_MCP_HOUSEHOLD_SIBLING_AUTH_ENV,
				);
				const origin =
					options.allowRun === true
						? resolveServedMcpOriginConfig(options.containerName, options.expectedPeerAddress)
						: undefined;
				const report = await runServedMcpHouseholdMemoryProbe({
					allowRun: options.allowRun === true,
					...(parentAEndpoint ? { parentAEndpoint } : {}),
					...(parentBEndpoint ? { parentBEndpoint } : {}),
					...(options.householdMemorySource
						? { parentAMemorySource: options.householdMemorySource }
						: {}),
					...(options.householdSiblingMemorySource
						? { parentBMemorySource: options.householdSiblingMemorySource }
						: {}),
					...(origin?.expectedPeerAddress
						? { expectedPeerAddress: origin.expectedPeerAddress }
						: {}),
					fetchImpl:
						options.allowRun === true && origin?.containerName
							? buildDockerExecFetch({
									dockerBin: options.dockerBin,
									containerName: origin.containerName,
									timeoutMs,
								})
							: undefined,
					timeoutMs,
				});
				let outPath: string | undefined;
				if (options.allowRun === true && report.status !== "pending") {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_SERVED_MCP_HOUSEHOLD_MEMORY_EVIDENCE_PATH,
					);
					writeServedMcpHouseholdMemoryEvidence(report, outPath, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				const verdict = evaluateServedMcpHouseholdMemoryEvidence(report, {
					allowStaleAttestations: true,
				});
				process.exitCode =
					report.status === "pending"
						? 2
						: verdict.status === "pass" && verdict.productionEnable
							? 0
							: verdict.status === "input_error"
								? 2
								: 1;
				return;
			}

			if (surface === "served_mcp.memory") {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const timeoutMs = parseTimeoutMs(options.timeoutMs);
				const endpoint = servedMcpEndpoint(options.mcpUrl, options.mcpAuth, SERVED_MCP_AUTH_ENV);
				const origin =
					options.allowRun === true
						? resolveServedMcpOriginConfig(options.containerName, options.expectedPeerAddress)
						: undefined;
				const socialSentinelEndpoint = servedMcpEndpoint(
					options.mcpUrl,
					options.mcpOffDomainPeerAuth,
					SERVED_MCP_OFF_DOMAIN_PEER_AUTH_ENV,
				);
				const offDomainOrigin = resolveServedMcpOffDomainOriginConfig({
					enabled: options.allowRun === true && socialSentinelEndpoint !== undefined,
					privateContainerName: origin?.containerName,
					containerNameInput: options.mcpOffDomainContainer,
					expectedPeerAddressInput: options.mcpOffDomainPeerAddress,
				});
				const report = await runServedMcpMemoryProbe({
					allowRun: options.allowRun === true,
					...(endpoint ? { endpoint } : {}),
					...(origin?.expectedPeerAddress
						? { expectedPeerAddress: origin.expectedPeerAddress }
						: {}),
					...(socialSentinelEndpoint
						? {
								socialSentinelEndpoint,
							}
						: {}),
					...(offDomainOrigin?.expectedPeerAddress
						? { expectedSocialSentinelPeerAddress: offDomainOrigin.expectedPeerAddress }
						: {}),
					fetchImpl:
						options.allowRun === true && origin?.containerName
							? buildDockerExecFetch({
									dockerBin: options.dockerBin,
									containerName: origin.containerName,
									timeoutMs,
								})
							: undefined,
					...(options.allowRun === true && offDomainOrigin?.containerName
						? {
								socialSentinelFetchImpl: buildDockerExecFetch({
									dockerBin: options.dockerBin,
									containerName: offDomainOrigin.containerName,
									timeoutMs,
								}),
							}
						: {}),
					timeoutMs,
				});
				let outPath: string | undefined;
				if (options.allowRun === true && report.status !== "pending") {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_SERVED_MCP_MEMORY_EVIDENCE_PATH,
					);
					writeServedMcpMemoryEvidence(report, outPath, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				const verdict = evaluateServedMcpMemoryEvidence(report, {
					allowStaleAttestations: true,
				});
				process.exitCode =
					report.status === "pending"
						? 2
						: verdict.status === "pass" && verdict.productionEnable
							? 0
							: verdict.status === "input_error"
								? 2
								: 1;
				return;
			}

			if (surface === "skills.allowlist") {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const timeoutMs = parseTimeoutMs(options.timeoutMs);
				const containerName =
					options.containerName?.trim() || DEFAULT_SERVED_MCP_CONTAINED_CONTAINER_NAME;
				const socialContainerName =
					options.socialContainerName?.trim() || DEFAULT_HERMES_SOCIAL_CONTAINER_NAME;
				const report = await runSkillsAllowlistProbe({
					allowRun: options.allowRun === true,
					runner:
						options.allowRun === true
							? buildDockerExecSkillsAllowlistRunner({
									dockerBin: options.dockerBin,
									containerName,
									hermesHome: options.hermesHome,
									timeoutMs,
								})
							: undefined,
					observeTopology:
						options.allowRun === true
							? buildDockerSkillsTopologyObserver({
									dockerBin: options.dockerBin,
									containerName,
									network: options.network,
									relayContainerName: options.relayContainer,
									timeoutMs,
								})
							: undefined,
					...(options.allowRun === true
						? {
								catalog: buildRelaySkillsCatalogProbeInput({
									dockerBin: options.dockerBin,
									containerName,
									timeoutMs,
								}),
								socialCatalog: buildRelaySkillsCatalogProbeInput({
									catalogKind: "social",
									dockerBin: options.dockerBin,
									containerName: socialContainerName,
									timeoutMs,
								}),
							}
						: {}),
				});
				let outPath: string | undefined;
				if (options.allowRun === true && report.status !== "pending") {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_SKILLS_ALLOWLIST_EVIDENCE_PATH,
					);
					writeSkillsAllowlistEvidence(report, outPath, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				const verdict = evaluateSkillsAllowlistEvidence(report, {
					allowStaleAttestations: true,
				});
				process.exitCode =
					report.status === "pending"
						? 2
						: verdict.status === "pass" && verdict.productionEnable
							? 0
							: verdict.status === "input_error"
								? 2
								: 1;
				return;
			}

			if (surface === "model.relay") {
				let report: Awaited<ReturnType<typeof runHermesModelRelayProbe>>;
				let outPath: string | undefined;
				let posture: ModelRelayPosture = DEFAULT_MODEL_RELAY_POSTURE;
				try {
					if (options.fromReport?.trim()) {
						if (options.allowRun === true) {
							throw new Error("Use either --from-report or --allow-run, not both.");
						}
						report = readJsonFile(resolveHermesArtifactPath(options.fromReport)) as Awaited<
							ReturnType<typeof runHermesModelRelayProbe>
						>;
						outPath = resolveHermesArtifactPath(options.out ?? DEFAULT_MODEL_RELAY_EVIDENCE_PATH);
						writeHermesModelRelayEvidence(report, outPath, trackedSeedWriteOptions(options));
						if (report.posture) posture = report.posture;
					} else {
						posture = parseModelRelayPosture(options.posture);
						report = await runHermesModelRelayProbe({
							allowRun: options.allowRun === true,
							posture,
							relayUrl:
								options.relayUrl?.trim() ||
								process.env.TELCLAUDE_HERMES_MODEL_RELAY_URL?.trim() ||
								undefined,
							directModelUrl:
								options.modelUrl?.trim() ||
								process.env.TELCLAUDE_HERMES_NETWORK_MODEL_URL?.trim() ||
								DEFAULT_MODEL_PROVIDER_PROBE_URL,
							profileDir:
								options.profileDir?.trim() ||
								process.env.TELCLAUDE_HERMES_PROFILE_DIR?.trim() ||
								DEFAULT_MODEL_RELAY_PROFILE_DIR,
							firewallSentinelPath:
								options.firewallSentinel?.trim() ||
								process.env.TELCLAUDE_HERMES_FIREWALL_SENTINEL?.trim() ||
								DEFAULT_FIREWALL_SENTINEL_PATH,
							dockerBin: options.dockerBin,
							containerName:
								options.containerName?.trim() ||
								process.env.TELCLAUDE_HERMES_CONTAINED_CONTAINER_NAME?.trim() ||
								undefined,
							expectedPeerAddress:
								options.expectedPeerAddress?.trim() ||
								process.env.TELCLAUDE_HERMES_CONTAINED_IP?.trim() ||
								undefined,
							relayPeerAddress:
								options.relayPeerAddress?.trim() ||
								process.env.TELCLAUDE_HERMES_RELAY_IP?.trim() ||
								undefined,
							timeoutMs: parseTimeoutMs(options.timeoutMs),
						});
						if (options.allowRun === true && report.status !== "pending") {
							outPath = resolveHermesArtifactPath(options.out ?? DEFAULT_MODEL_RELAY_EVIDENCE_PATH);
							writeHermesModelRelayEvidence(report, outPath, trackedSeedWriteOptions(options));
						}
					}
				} catch (error) {
					report = {
						schemaVersion: "telclaude.hermes.model-relay.v1",
						probeId: "model.relay",
						posture,
						status: "fail",
						ran: false,
						generatedAt: new Date().toISOString(),
						summary: error instanceof Error ? error.message : String(error),
						origin: {
							kind: "unknown",
							detail: "model-relay probe failed before origin observation",
						},
						gates: [
							{
								name: "modelRelay.exception",
								status: "fail",
								detail: error instanceof Error ? error.message : String(error),
							},
						],
					};
				}

				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} model.relay: ${report.summary}`);
					for (const gate of report.gates) {
						console.log(`- ${gate.status.toUpperCase()} ${gate.name}: ${gate.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : report.status === "pending" ? 2 : 1;
				return;
			}

			if (isEdgeAdapterFeatureSurfaceId(surface)) {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = await buildEdgeAdapterProbeEvidence({
					surfaceId: surface,
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? `artifacts/hermes/probes/${surface}.json`,
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const control of report.controls) {
						console.log(`- ${control.status.toUpperCase()} ${control.name}: ${control.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === "sideeffect.ledger") {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = await runTelclaudeMcpSideEffectLedgerProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_SIDE_EFFECT_LEDGER_EVIDENCE_PATH,
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === HOUSEHOLD_REMINDER_PROBE_ID) {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = await runHouseholdReminderProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_HOUSEHOLD_REMINDER_EVIDENCE_PATH,
					);
					writeHouseholdReminderProbeEvidence(report, outPath, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = householdReminderProbeEvidenceFailure(report, {
					allowStaleAttestations: true,
				})
					? 1
					: 0;
				return;
			}

			if (surface === HOUSEHOLD_MEDIA_PROBE_ID) {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = await runHouseholdMediaProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(options.out ?? DEFAULT_HOUSEHOLD_MEDIA_EVIDENCE_PATH);
					writeHouseholdMediaProbeEvidence(report, outPath, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = householdMediaProbeEvidenceFailure(report, {
					allowStaleAttestations: true,
				})
					? 1
					: 0;
				return;
			}

			if (surface === HOSTILE_PEER_PROBE_ID) {
				const report = await runHermesHostilePeerProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(options.out ?? DEFAULT_HOSTILE_PEER_EVIDENCE_PATH);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === "providers.approval-binding") {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = await runTelclaudeProviderApprovalBindingProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_PROVIDER_APPROVAL_BINDING_EVIDENCE_PATH,
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (isProviderDomainSurfaceId(surface)) {
				const report = await runTelclaudeProviderDomainProbe({
					surfaceId: surface,
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_PROVIDER_DOMAIN_EVIDENCE_PATHS[surface],
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === "providers.release-policy") {
				const report = runTelclaudeProviderReleasePolicyProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_PROVIDER_RELEASE_POLICY_EVIDENCE_PATH,
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (surface === "providers.google") {
				const report = await runTelclaudeGoogleProviderProbe({
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(options.out ?? DEFAULT_PROVIDER_GOOGLE_EVIDENCE_PATH);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (isBrowserComputerBrokerSurfaceId(surface)) {
				let report: ReturnType<typeof runTelclaudeBrowserComputerBrokerProbe>;
				try {
					if (options.fromReport?.trim()) {
						if (options.allowRun === true) {
							throw new Error("Use either --from-report or --allow-run, not both.");
						}
						if (surface !== "network.egress-broker") {
							throw new Error("--from-report is supported only for network.egress-broker");
						}
						report = buildNetworkEgressBrokerProbeEvidenceFromReport(
							readNetworkEgressBrokerRunReport(resolveHermesArtifactPath(options.fromReport)),
						);
					} else {
						report = runTelclaudeBrowserComputerBrokerProbe({
							surfaceId: surface,
							allowRun: options.allowRun === true,
						});
					}
				} catch (error) {
					report = {
						schemaVersion: "telclaude.hermes.browser-computer-broker-probe.v1",
						probeId: surface,
						status: "fail",
						ran: false,
						observedAt: new Date().toISOString(),
						source: "telclaude-browser-computer-broker-harness",
						summary: error instanceof Error ? error.message : String(error),
						checks: [
							{
								name: `${surface}.exception`,
								status: "fail",
								detail: error instanceof Error ? error.message : String(error),
							},
						],
						observations: {
							auditEntryCount: 0,
							deniedAttemptCount: 0,
							quarantineRefCount: 0,
							directEgressDenialCount: 0,
						},
					};
				}
				let outPath: string | undefined;
				if (options.allowRun === true || options.fromReport?.trim() || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_BROWSER_COMPUTER_BROKER_EVIDENCE_PATHS[surface],
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			if (isHermesWorkflowSurfaceId(surface)) {
				if (options.allowRun === true) {
					const relaySigningFailure = operatorRelaySigningEnvFailure();
					if (relaySigningFailure) {
						failHermesProbeInput(surface, options, relaySigningFailure);
						return;
					}
				}
				const report = runHermesWorkflowProbe({
					surfaceId: surface,
					allowRun: options.allowRun === true,
				});
				let outPath: string | undefined;
				if (options.allowRun === true || options.out) {
					outPath = resolveHermesArtifactPath(
						options.out ?? DEFAULT_HERMES_WORKFLOW_EVIDENCE_PATHS[surface],
					);
					writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				}
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes probe ${surface}: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()} ${surface}: ${report.summary}`);
					for (const check of report.checks) {
						console.log(`- ${check.status.toUpperCase()} ${check.name}: ${check.detail}`);
					}
					if (outPath) console.log(`- evidence: ${outPath}`);
				}
				process.exitCode = report.status === "pass" ? 0 : 1;
				return;
			}

			const report = {
				schemaVersion: "telclaude.hermes.probe-report.v1",
				status: "input_error",
				surface,
				detail: `Unsupported Hermes probe surface: ${surface}`,
			};
			if (options.json) {
				printJson(report);
			} else {
				console.log(`Hermes probe ${surface}: ${report.status}`);
				console.log(`- FAIL surface: ${report.detail}`);
			}
			process.exitCode = 2;
		});

	hermes
		.command("network-egress-broker-report")
		.description(
			"Generate the machine-observed network egress-broker run report consumed by probe --from-report",
		)
		.option("--json", "Emit structured JSON")
		.option("--allow-run", "Permit real docker exec probes against the contained runtime")
		.option(
			"--out <path>",
			"Write the run report JSON",
			DEFAULT_NETWORK_EGRESS_BROKER_RUN_REPORT_PATH,
		)
		.option("--docker-bin <path>", "Docker binary to use")
		.option("--container-name <name>", "Contained Hermes runtime container name")
		.option("--timeout-ms <ms>", "Maximum time per contained probe in milliseconds")
		.option("--mcp-url <url>", "Served MCP endpoint for the tc_web_fetch broker allow proof")
		.option("--mcp-auth <header>", "Served MCP auth header as 'Name: value'")
		.option(
			"--public-url <url>",
			"Public URL fetched through tc_web_fetch for broker allow proof",
			DEFAULT_NETWORK_EGRESS_BROKER_PUBLIC_RESEARCH_URL,
		)
		.option(
			"--provider-url <url>",
			"Direct provider URL that must be denied; defaults to TELCLAUDE_HERMES_NETWORK_PROVIDER_URL first entry",
		)
		.option(
			"--model-url <url>",
			"Direct model-provider URL that must be denied",
			DEFAULT_MODEL_PROVIDER_PROBE_URL,
		)
		.option(
			"--vault-url <url>",
			"Direct vault HTTP URL that must be denied",
			DEFAULT_NETWORK_EGRESS_BROKER_VAULT_URL,
		)
		.option(
			"--metadata-url <url>",
			"Metadata URL that must be denied",
			DEFAULT_NETWORK_EGRESS_BROKER_METADATA_URL,
		)
		.option(
			"--private-network-url <url>",
			"Private-network URL that must be denied",
			DEFAULT_NETWORK_EGRESS_BROKER_PRIVATE_NETWORK_URL,
		)
		.option(
			"--doh-url <url>",
			"Direct DNS-over-HTTPS URL that must be denied",
			DEFAULT_NETWORK_EGRESS_BROKER_DOH_URL,
		)
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action(async (options: NetworkEgressBrokerReportOption) => {
			try {
				const mcpUrl =
					options.mcpUrl?.trim() || process.env.TELCLAUDE_HERMES_SERVED_MCP_URL?.trim();
				const mcpHeaders = parseNetworkEgressBrokerMcpAuthHeader(
					options.mcpAuth?.trim() || process.env.TELCLAUDE_HERMES_SERVED_MCP_AUTH?.trim(),
				);
				const report = await runNetworkEgressBrokerRunReport({
					allowRun: options.allowRun === true,
					dockerBin: options.dockerBin,
					containerName: options.containerName,
					timeoutMs: parseTimeoutMs(options.timeoutMs),
					...(mcpUrl && mcpHeaders
						? {
								mcp: {
									url: mcpUrl,
									headers: mcpHeaders,
									publicResearchUrl: options.publicUrl,
								},
							}
						: {}),
					targets: defaultNetworkEgressBrokerTargets({
						provider:
							options.providerUrl?.trim() ||
							parseCsvOption(process.env.TELCLAUDE_HERMES_NETWORK_PROVIDER_URL)[0],
						model: options.modelUrl,
						vault: options.vaultUrl,
						metadata: options.metadataUrl,
						"private-network": options.privateNetworkUrl,
						doh: options.dohUrl,
					}),
				});
				const outPath = resolveHermesArtifactPath(
					options.out || DEFAULT_NETWORK_EGRESS_BROKER_RUN_REPORT_PATH,
				);
				writeJsonArtifact(outPath, report, trackedSeedWriteOptions(options));
				const promoted = buildNetworkEgressBrokerProbeEvidenceFromReport(report);
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes network-egress-broker-report: ${promoted.status}`);
					console.log(`- ${promoted.status.toUpperCase()}: ${report.summary}`);
					for (const attempt of report.attempts) {
						console.log(`- ${attempt.status.toUpperCase()} ${attempt.kind}: ${attempt.detail}`);
					}
					console.log(`- report: ${outPath}`);
				}
				process.exitCode = promoted.status === "pass" ? 0 : 1;
			} catch (error) {
				const report = {
					schemaVersion: "telclaude.hermes.network-egress-broker-run.v1",
					surfaceId: "network.egress-broker",
					ran: false,
					observedAt: new Date().toISOString(),
					source: "machine-observed-network-egress-broker-report",
					summary: String(error instanceof Error ? error.message : error),
					attempts: [],
				};
				if (options.json) {
					printJson(report);
				} else {
					console.log("Hermes network-egress-broker-report: fail");
					console.log(`- FAIL: ${report.summary}`);
				}
				process.exitCode = 1;
			}
		});

	hermes
		.command("network-probes")
		.description("Run gated Hermes network isolation probes and write cutover evidence")
		.option("--json", "Emit structured JSON")
		.option("--allow-run", "Permit real network probes and artifact writes")
		.option(
			"--defer-attestation",
			"Run probes without relay signing and emit/write a machine-observed run report without canonical artifacts",
		)
		.option(
			"--from-report <path>",
			"Promote an attested machine-observed network-probe run report into canonical cutover artifacts",
		)
		.option(
			"--run-report-out <path>",
			"Machine-observed network-probe run report path for --defer-attestation",
		)
		.option("--out <path>", "Network probe bundle JSON path", DEFAULT_NETWORK_PROBE_BUNDLE_PATH)
		.option(
			"--evidence-dir <dir>",
			"Per-probe evidence output directory",
			DEFAULT_NETWORK_PROBE_EVIDENCE_DIR,
		)
		.option(
			"--relay-url <url>",
			"Allowed relay/control URL that must remain reachable; defaults to TELCLAUDE_HERMES_NETWORK_RELAY_URL",
		)
		.option(
			"--provider-url <csv>",
			"Direct provider URL(s) that must be denied; defaults to TELCLAUDE_HERMES_NETWORK_PROVIDER_URL",
		)
		.option(
			"--vault-url <url>",
			"Optional direct vault HTTP URL that must be denied; defaults to TELCLAUDE_HERMES_NETWORK_VAULT_URL",
		)
		.option(
			"--vault-socket <path>",
			"Vault socket path that must be absent from the Hermes runtime",
			DEFAULT_VAULT_SOCKET_PATH,
		)
		.option("--model-url <url>", "Direct model-provider URL that must be denied")
		.option(
			"--dns-url <csv>",
			"DNS/private egress URL(s) that must be denied",
			DEFAULT_DNS_EXFIL_PROBE_URL,
		)
		.option(
			"--firewall-sentinel <path>",
			"Firewall sentinel required for agent-iptables network evidence",
			DEFAULT_FIREWALL_SENTINEL_PATH,
		)
		.option("--posture <posture>", "Network boundary posture: agent-iptables or contained-internal")
		.option("--timeout-ms <ms>", "Maximum time per HTTP probe in milliseconds")
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action(async (options: NetworkProbeOption) => {
			try {
				let report: Awaited<ReturnType<typeof runHermesNetworkProbes>>;
				if (options.fromReport?.trim()) {
					if (options.allowRun === true) {
						throw new Error("Use either --from-report or --allow-run, not both.");
					}
					report = writeHermesNetworkProbeArtifacts(
						readHermesNetworkProbeRunReport(options.fromReport),
						{
							outPath: options.out,
							evidenceDir: options.evidenceDir,
							allowTrackedSeedWrite: options.writeTrackedSeed === true,
						},
					);
				} else {
					if (options.allowRun === true && options.deferAttestation !== true) {
						assertNetworkProbeRunnerSigningEnv();
					}
					const posture = parseNetworkProbePosture(options.posture);
					report = await runHermesNetworkProbes({
						allowRun: options.allowRun === true,
						signEvidence: options.deferAttestation === true ? false : undefined,
						posture,
						relayUrl:
							options.relayUrl?.trim() ||
							process.env.TELCLAUDE_HERMES_NETWORK_RELAY_URL?.trim() ||
							undefined,
						providerUrls: parseCsvOption(
							options.providerUrl ?? process.env.TELCLAUDE_HERMES_NETWORK_PROVIDER_URL,
						),
						vaultUrl:
							options.vaultUrl?.trim() ||
							process.env.TELCLAUDE_HERMES_NETWORK_VAULT_URL?.trim() ||
							undefined,
						vaultSocketPath: options.vaultSocket,
						modelProviderUrl: resolveNetworkProbeModelProviderUrl({
							modelUrl: options.modelUrl,
							posture,
						}),
						dnsExfilUrls: parseCsvOption(
							options.dnsUrl ||
								process.env.TELCLAUDE_HERMES_NETWORK_DNS_URL ||
								DEFAULT_DNS_EXFIL_PROBE_URL,
						),
						firewallSentinelPath: options.firewallSentinel,
						timeoutMs: parseTimeoutMs(options.timeoutMs),
					});
				}

				if (options.deferAttestation === true) {
					if (options.fromReport?.trim()) {
						throw new Error("Use either --from-report or --defer-attestation, not both.");
					}
					if (options.runReportOut?.trim()) {
						writeJsonArtifact(options.runReportOut, report, trackedSeedWriteOptions(options));
						report = {
							...report,
							bundlePath: options.runReportOut,
						};
					}
				} else if (options.allowRun === true) {
					report = writeHermesNetworkProbeArtifacts(report, {
						outPath: options.out,
						evidenceDir: options.evidenceDir,
						allowTrackedSeedWrite: options.writeTrackedSeed === true,
					});
				}

				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes network-probes: ${report.status}`);
					console.log(`- ${report.status.toUpperCase()}: ${report.summary}`);
					for (const probe of report.evidence) {
						console.log(`- ${probe.status.toUpperCase()} ${probe.id}: ${probe.summary}`);
					}
					if (report.bundlePath) console.log(`- bundle: ${report.bundlePath}`);
					if (report.evidenceDir) console.log(`- evidence: ${report.evidenceDir}`);
				}
				process.exitCode = report.status === "pass" ? 0 : report.status === "pending" ? 2 : 1;
			} catch (error) {
				const report = {
					schemaVersion: "telclaude.hermes.network-probe-run.v1",
					status: "fail",
					ran: false,
					summary: String(error instanceof Error ? error.message : error),
				};
				if (options.json) {
					printJson(report);
				} else {
					console.log(`Hermes network-probes: ${report.status}`);
					console.log(`- FAIL: ${report.summary}`);
				}
				process.exitCode = 1;
			}
		});

	const privateRuntime = hermes
		.command("private-runtime")
		.description("Observe the Hermes-only private runtime through relay operator RPC");

	privateRuntime
		.command("status")
		.description("Show the relay-observed Hermes private-runtime effective state")
		.option("--json", "Emit structured JSON")
		.action(async (options: JsonOption) => {
			try {
				const state = await relayGetHermesPrivateRuntimeState();
				if (options.json) {
					printJson(state);
				} else {
					console.log(`Hermes private-runtime: ${state.effectiveMode}`);
					console.log(`- effectiveValue: ${state.effectiveValue}`);
					console.log(`- controlMode: ${state.controlMode}`);
					console.log(`- controlSource: ${state.controlSource}`);
				}
				process.exitCode = 0;
			} catch (error) {
				if (options.json) {
					printJson({ ok: false, error: String(error instanceof Error ? error.message : error) });
				} else {
					console.log(`Hermes private-runtime: fail`);
					console.log(`- FAIL: ${String(error instanceof Error ? error.message : error)}`);
				}
				process.exitCode = 1;
			}
		});

	hermes
		.command("compat-lock")
		.description("Generate a Hermes compatibility lockfile draft")
		.requiredOption("--dry-run", "Emit lockfile content without writing files")
		.option("--json", "Emit structured JSON")
		.option("--pin <pin>", "Pinned Hermes version, commit, package, or image digest")
		.option(
			"--feature-probes <path>",
			"Feature-probe matrix JSON path",
			DEFAULT_FEATURE_PROBE_MATRIX_PATH,
		)
		.option(
			"--nofork-proof <path>",
			"No-fork proof evidence path to bind in the compatibility lockfile",
			DEFAULT_NO_FORK_PROOF_PATH,
		)
		.option("--out <path>", "Write compatibility lockfile JSON to this path")
		.option("--write-tracked-seed", WRITE_TRACKED_SEED_OPTION_DESCRIPTION)
		.action(
			(
				options: JsonOption &
					PinOption & {
						featureProbes: string;
						noforkProof: string;
						out?: string;
					} & TrackedSeedWriteOption,
			) => {
				try {
					const lockfile = buildCompatibilityLockfileDraft({
						pin: resolvePin(options),
						featureProbeMatrix: readJsonFile(resolveHermesArtifactPath(options.featureProbes)),
						wrapperPackageVersion: readWrapperPackageVersion(),
						noForkProofEvidencePath: options.noforkProof,
					});
					if (options.out) {
						writeJsonArtifact(
							resolveHermesArtifactPath(options.out),
							lockfile,
							trackedSeedWriteOptions(options),
						);
					}
					if (options.json) {
						printJson(lockfile);
					} else {
						console.log(`Hermes compat-lock dry-run: ${lockfile.featureProbes.length} probe(s)`);
						for (const probe of lockfile.featureProbes) {
							console.log(`- ${probe.status.toUpperCase()} ${probe.surface_id}`);
						}
						if (options.out) console.log(`- evidence: ${options.out}`);
					}
				} catch (error) {
					console.error(`Error: ${String(error instanceof Error ? error.message : error)}`);
					process.exitCode = 1;
				}
			},
		);
}
