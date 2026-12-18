#!/bin/sh
set -eu

die() {
	printf 'telclaude hermes contained entrypoint: %s\n' "$*" >&2
	exit 1
}

copy_description_chain() {
	rel_dir=$1
	while [ "$rel_dir" != "." ] && [ -n "$rel_dir" ]; do
		src_desc="${SOURCE_SKILLS_DIR}/${rel_dir}/DESCRIPTION.md"
		if [ -f "$src_desc" ]; then
			dst_desc="${CURATED_SKILLS_DIR}/${rel_dir}/DESCRIPTION.md"
			mkdir -p "$(dirname "$dst_desc")"
			cp "$src_desc" "$dst_desc"
		fi
		next_dir=$(dirname "$rel_dir")
		[ "$next_dir" = "$rel_dir" ] && break
		rel_dir=$next_dir
	done
}

restore_owner_write_if_present() {
	target=$1
	if [ -d "$target" ]; then
		chmod -R u+w "$target" 2>/dev/null || true
	fi
}

prepare_managed_skills_dir() {
	if [ -e "$DEST_SKILLS_DIR" ]; then
		[ -d "$DEST_SKILLS_DIR" ] || die "managed skills path is not a directory: $DEST_SKILLS_DIR"
		if [ -w "$DEST_SKILLS_DIR" ]; then
			restore_owner_write_if_present "$DEST_SKILLS_DIR"
			rm -rf "$DEST_SKILLS_DIR"
			mkdir -p "$DEST_SKILLS_DIR"
		fi
	else
		mkdir -p "$DEST_SKILLS_DIR"
	fi

	[ -d "$DEST_SKILLS_DIR" ] || die "managed skills directory missing: $DEST_SKILLS_DIR"
	if [ -n "$(find "$DEST_SKILLS_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]; then
		die "managed skills directory must be empty: $DEST_SKILLS_DIR"
	fi
}

SOURCE_SKILLS_DIR=${TELCLAUDE_HERMES_SOURCE_SKILLS_DIR:-/opt/hermes/skills}
ALLOWLIST_PATH=${TELCLAUDE_HERMES_SKILL_ALLOWLIST:-/tmp/telclaude-hermes-contained-skills.allowlist}
HERMES_HOME=${HERMES_HOME:-/home/hermes/.hermes}
HERMES_RUNTIME_UID=${TELCLAUDE_HERMES_RUNTIME_UID:-10000}
HERMES_RUNTIME_GID=${TELCLAUDE_HERMES_RUNTIME_GID:-10000}
CURATED_SKILLS_DIR=${TELCLAUDE_HERMES_CURATED_BUNDLED_SKILLS:-/home/hermes/.telclaude-curated-bundled-skills}
DEST_SKILLS_DIR="${HERMES_HOME}/skills"
CODEX_PROVIDER=${HERMES_INFERENCE_PROVIDER:-}
CODEX_MODEL=${HERMES_INFERENCE_MODEL:-}
CODEX_BASE_URL=${HERMES_CODEX_BASE_URL:-}
TELCLAUDE_MCP_URL=${TELCLAUDE_HERMES_MCP_URL:-http://telclaude:8793/mcp}
TELCLAUDE_MCP_RELAY_TOKEN=${TELCLAUDE_HERMES_MCP_RELAY_TOKEN:-}
SKILL_CATALOG_MOUNT=${TELCLAUDE_HERMES_SKILL_CATALOG_MOUNT:-/opt/data/telclaude-hermes-skill-catalog}
CATALOG_SKILLS_DIR="${SKILL_CATALOG_MOUNT}/skills"
PROFILE_ONLY=0

# Relay-owned skill catalog (read-only mount). When present, every entry must
# pass the same path-safety discipline as the curated allowlist; any entry with
# a scripts/ directory, a symlink, or an executable file fails the boot loudly.
# Validated entries are served to upstream Hermes via skills.external_dirs.
validate_catalog_skill_entry() {
	entry_path=$1
	entry_name=$(basename "$entry_path")
	case "$entry_name" in
		*..*|.*|*' '*|*'	'*)
			die "invalid catalog skill name: $entry_name"
			;;
	esac
	[ ! -L "$entry_path" ] || die "catalog skill is a symlink: $entry_name"
	[ -d "$entry_path" ] || die "catalog entry is not a directory: $entry_name"
	[ -f "${entry_path}/SKILL.md" ] || die "catalog skill missing SKILL.md: $entry_name"
	if [ -n "$(find "$entry_path" -type d -name scripts -print 2>/dev/null | head -n 1)" ]; then
		die "catalog skill contains a scripts/ directory: $entry_name"
	fi
	if [ -n "$(find "$entry_path" -type l -print 2>/dev/null | head -n 1)" ]; then
		die "catalog skill contains a symlink: $entry_name"
	fi
	if [ -n "$(find "$entry_path" -type f \( -perm -0100 -o -perm -0010 -o -perm -0001 \) -print 2>/dev/null | head -n 1)" ]; then
		die "catalog skill contains an executable file: $entry_name"
	fi
}

SKILLS_EXTERNAL_DIRS_BLOCK="
  external_dirs:
    - \"${CURATED_SKILLS_DIR}\""
CATALOG_ENABLED=0
if [ -d "$SKILL_CATALOG_MOUNT" ]; then
	CATALOG_ENABLED=1
	case "$SKILL_CATALOG_MOUNT" in
		/*) ;;
		*) die "skill catalog mount must be an absolute path: $SKILL_CATALOG_MOUNT" ;;
	esac
	if [ -d "$CATALOG_SKILLS_DIR" ]; then
		for entry_path in "$CATALOG_SKILLS_DIR"/* "$CATALOG_SKILLS_DIR"/.[!.]* "$CATALOG_SKILLS_DIR"/..?*; do
			[ -e "$entry_path" ] || [ -L "$entry_path" ] || continue
			validate_catalog_skill_entry "$entry_path"
		done
	fi
	SKILLS_EXTERNAL_DIRS_BLOCK="${SKILLS_EXTERNAL_DIRS_BLOCK}
    - \"${CATALOG_SKILLS_DIR}\""
fi

# Relay-side preflight: validate the catalog mount and report, without touching
# HERMES_HOME or launching Hermes.
if [ "${1:-}" = "validate-catalog-only" ]; then
	if [ "$CATALOG_ENABLED" = "1" ]; then
		printf 'telclaude hermes contained entrypoint: catalog enabled at %s\n' "$CATALOG_SKILLS_DIR"
	else
		printf 'telclaude hermes contained entrypoint: catalog disabled (no mount at %s)\n' "$SKILL_CATALOG_MOUNT"
	fi
	exit 0
fi

if [ "${1:-}" = "provision-profile-only" ]; then
	PROFILE_ONLY=1
fi

[ -d "$SOURCE_SKILLS_DIR" ] || die "source skills directory missing: $SOURCE_SKILLS_DIR"
[ -f "$ALLOWLIST_PATH" ] || die "skill allowlist missing: $ALLOWLIST_PATH"

allow_profile_only_tmp_path() {
	target=$1
	[ "$PROFILE_ONLY" = "1" ] || return 1
	[ "${TELCLAUDE_HERMES_ENTRYPOINT_TEST_ALLOW_TMP_HOME:-}" = "1" ] || return 1
	case "$target" in
		/tmp/hermes-entrypoint-profile-*|/tmp/hermes-entrypoint-curated-*) return 0 ;;
	esac
	return 1
}

case "$HERMES_HOME" in
	/home/hermes/*) ;;
	*) allow_profile_only_tmp_path "$HERMES_HOME" || die "refusing to manage HERMES_HOME outside /home/hermes: $HERMES_HOME" ;;
esac

case "$CURATED_SKILLS_DIR" in
	/home/hermes/*) ;;
	*) allow_profile_only_tmp_path "$CURATED_SKILLS_DIR" || die "refusing to build curated skills outside /home/hermes: $CURATED_SKILLS_DIR" ;;
esac

restore_owner_write_if_present "$CURATED_SKILLS_DIR"
rm -rf "$CURATED_SKILLS_DIR"
mkdir -p "$CURATED_SKILLS_DIR" "$HERMES_HOME"
if [ "$(id -u)" = "0" ]; then
	chown "0:$HERMES_RUNTIME_GID" "$HERMES_HOME"
	chmod 1770 "$HERMES_HOME"
	chown "$HERMES_RUNTIME_UID:$HERMES_RUNTIME_GID" "$CURATED_SKILLS_DIR"
else
	chmod 700 "$HERMES_HOME"
fi

count=0
while IFS= read -r rel || [ -n "$rel" ]; do
	case "$rel" in
		""|\#*) continue ;;
	esac
	case "$rel" in
		/*|*..*|*//*|.*|*/.*|*' '*|*'	'*)
			die "invalid allowlist path: $rel"
			;;
	esac

	src="${SOURCE_SKILLS_DIR}/${rel}"
	dst="${CURATED_SKILLS_DIR}/${rel}"
	[ -d "$src" ] || die "allowlisted skill missing: $rel"
	[ -f "${src}/SKILL.md" ] || die "allowlisted path is not a skill: $rel"

	mkdir -p "$(dirname "$dst")"
	cp -R "$src" "$dst"
	copy_description_chain "$(dirname "$rel")"
	count=$((count + 1))
done < "$ALLOWLIST_PATH"

[ "$count" -gt 0 ] || die "skill allowlist is empty"

prepare_managed_skills_dir
cp "$ALLOWLIST_PATH" "${HERMES_HOME}/telclaude-contained-skills.allowlist"
# Upstream Hermes treats HERMES_HOME/skills as its managed, writable skill
# source. Telclaude serves curated skills through skills.external_dirs instead,
# and keeps the managed directory empty/non-writable so skill_manage(create)
# cannot add agent-authored skills inside the hostile runtime.
touch "${HERMES_HOME}/.no-bundled-skills"
find "$CURATED_SKILLS_DIR" -type d -exec chmod 0550 {} +
find "$CURATED_SKILLS_DIR" -type f -exec chmod 0440 {} +
if ! chmod 0550 "$DEST_SKILLS_DIR" 2>/dev/null; then
	[ ! -w "$DEST_SKILLS_DIR" ] || die "failed to harden managed skills directory: $DEST_SKILLS_DIR"
fi
[ ! -w "$DEST_SKILLS_DIR" ] || die "managed skills directory remains writable: $DEST_SKILLS_DIR"
chmod 0440 "${HERMES_HOME}/telclaude-contained-skills.allowlist" "${HERMES_HOME}/.no-bundled-skills"
if [ "$(id -u)" = "0" ]; then
	chown -R "$HERMES_RUNTIME_UID:$HERMES_RUNTIME_GID" "$CURATED_SKILLS_DIR"
	chown "0:$HERMES_RUNTIME_GID" \
		"$DEST_SKILLS_DIR" \
		"${HERMES_HOME}/telclaude-contained-skills.allowlist" \
		"${HERMES_HOME}/.no-bundled-skills"
	find "$CURATED_SKILLS_DIR" -type d -exec chmod 0550 {} +
	find "$CURATED_SKILLS_DIR" -type f -exec chmod 0440 {} +
	chmod 0550 "$DEST_SKILLS_DIR"
	chmod 0440 "${HERMES_HOME}/telclaude-contained-skills.allowlist" "${HERMES_HOME}/.no-bundled-skills"
fi

fetch_peer_bound_codex_relay_token() {
	mint_url=$1
	mcp_token=$2
	token_scope=$3
	timeout_seconds=${4:-300}
	if command -v python3 >/dev/null 2>&1; then
		py_bin=python3
	elif command -v python >/dev/null 2>&1; then
		py_bin=python
	else
		die "python is required to fetch a peer-bound Codex relay token from the relay"
	fi
	"$py_bin" - "$mint_url" "$mcp_token" "$token_scope" "$timeout_seconds" <<'PY'
import json
import sys
import time
import urllib.error
import urllib.request

mint_url = sys.argv[1]
mcp_token = sys.argv[2]
token_scope = sys.argv[3]
timeout_seconds = float(sys.argv[4])

if token_scope not in ("run", "server"):
    raise SystemExit(f"unsupported token scope: {token_scope}")

payload = json.dumps({"tokenScope": token_scope}).encode("utf-8")
deadline = time.monotonic() + timeout_seconds
last_error = None

while True:
    req = urllib.request.Request(
        mint_url,
        data=payload,
        headers={
            "Authorization": f"Bearer {mcp_token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        token = body.get("token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token.startswith("tc-openai-codex-relay-v1."):
            raise SystemExit("relay returned an invalid peer-bound Codex token")
        sys.stdout.write(token)
        sys.exit(0)
    except urllib.error.HTTPError as exc:
        if 400 <= exc.code < 500:
            raise SystemExit(f"relay rejected Codex token mint with HTTP {exc.code}")
        last_error = f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError) as exc:
        last_error = str(exc)

    if time.monotonic() >= deadline:
        raise SystemExit(
            f"failed to mint peer-bound Codex relay token after {int(timeout_seconds)}s ({last_error})"
        )
    time.sleep(1)
PY
}

wait_for_telclaude_mcp_relay() {
	host=$1
	port=$2
	timeout_seconds=${3:-300}
	python - "$host" "$port" "$timeout_seconds" <<'PY'
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
timeout_seconds = float(sys.argv[3])
deadline = time.monotonic() + timeout_seconds
last_error = None

while True:
	try:
		with socket.create_connection((host, port), timeout=2):
			print(
				f"telclaude hermes contained entrypoint: MCP relay reachable at {host}:{port}",
				flush=True,
			)
			sys.exit(0)
	except OSError as exc:
		last_error = exc
		if time.monotonic() >= deadline:
			print(
				"telclaude hermes contained entrypoint: MCP relay "
				f"{host}:{port} not reachable after {int(timeout_seconds)}s "
				f"({last_error}); continuing",
				file=sys.stderr,
				flush=True,
			)
			sys.exit(0)
		time.sleep(1)
PY
	}

assert_generated_profile_omits_token() {
	token=$1
	label=$2
	[ -n "$token" ] || return 0
	for generated_file in \
		"${HERMES_HOME}/config.yaml" \
		"${HERMES_HOME}/auth.json" \
		"${HERMES_HOME}/secret-manifest.json"
	do
		[ -f "$generated_file" ] || continue
		if grep -F -- "$token" "$generated_file" >/dev/null 2>&1; then
			die "generated HERMES_HOME file contains ${label}: $generated_file"
		fi
	done
}

if [ "$CODEX_PROVIDER" = "openai-codex" ]; then
	if [ -n "${TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN:-}" ]; then
		die "TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN master secret must not be passed to contained Hermes runtime"
	fi
	if [ -z "$CODEX_MODEL" ]; then
		# Keep the default model aligned with the relay's upstream mode so a
		# model/upstream mismatch never ships: the fleet gateway serves the
		# local qwen4 lane; the opt-in ChatGPT upstream serves Codex models.
		# Compose interpolation cannot branch on another variable, so the
		# entrypoint resolves the default here (compose passes it through
		# blank unless HERMES_INFERENCE_MODEL is set explicitly).
		case "${TELCLAUDE_CODEX_UPSTREAM:-gateway}" in
			chatgpt)
				CODEX_MODEL=gpt-5.5
				;;
			*)
				CODEX_MODEL=local-qwen4
				;;
		esac
		printf 'telclaude hermes contained entrypoint: HERMES_INFERENCE_MODEL unset; defaulting to %s for upstream %s\n' \
			"$CODEX_MODEL" "${TELCLAUDE_CODEX_UPSTREAM:-gateway}"
	elif [ "${TELCLAUDE_CODEX_UPSTREAM:-gateway}" != "chatgpt" ] && [ "$CODEX_MODEL" != "local-qwen4" ]; then
		# Explicit override wins, but warn when it cannot be served by the
		# upstream the relay routes the Hermes lane to (the fleet gateway
		# serves local-qwen4 only; a gpt-5.x model would 404 there).
		printf 'telclaude hermes contained entrypoint: WARNING: HERMES_INFERENCE_MODEL=%s explicitly set while upstream is the fleet gateway (serves local-qwen4 only); requests may be rejected\n' \
			"$CODEX_MODEL" >&2
	fi
	[ "$CODEX_BASE_URL" = "http://telclaude:8790/v1/openai-codex-proxy" ] || \
		die "HERMES_CODEX_BASE_URL must point at the Telclaude OpenAI Codex relay proxy"
	[ -n "$TELCLAUDE_MCP_RELAY_TOKEN" ] || die "TELCLAUDE_HERMES_MCP_RELAY_TOKEN is required"
	[ "$TELCLAUDE_MCP_URL" = "http://telclaude:8793/mcp" ] || \
		die "TELCLAUDE_HERMES_MCP_URL must point at the Telclaude live MCP relay"
	case "$TELCLAUDE_MCP_RELAY_TOKEN" in
		*[!A-Za-z0-9._~+/@:=,-]*)
			die "TELCLAUDE_HERMES_MCP_RELAY_TOKEN contains unsupported characters"
			;;
	esac
	case "$CODEX_MODEL" in
		*[!A-Za-z0-9._:/+-]*)
			die "HERMES_INFERENCE_MODEL contains unsupported characters"
			;;
	esac
	CODEX_TOKEN_MINT_URL="${CODEX_BASE_URL}/_telclaude/mint-token"
	if [ "$PROFILE_ONLY" = "1" ] && [ "${TELCLAUDE_HERMES_ENTRYPOINT_TEST_ALLOW_TMP_HOME:-}" = "1" ] && [ -n "${TELCLAUDE_HERMES_CODEX_MINT_URL:-}" ]; then
		case "$TELCLAUDE_HERMES_CODEX_MINT_URL" in
			http://127.0.0.1:*/v1/openai-codex-proxy/_telclaude/mint-token)
				CODEX_TOKEN_MINT_URL="$TELCLAUDE_HERMES_CODEX_MINT_URL"
				;;
			*)
				die "invalid test Codex mint URL: $TELCLAUDE_HERMES_CODEX_MINT_URL"
				;;
		esac
	fi
	CODEX_TOKEN_SCOPE=run
	if [ "${1:-}" = "gateway" ] && [ "${2:-}" = "run" ]; then
		CODEX_TOKEN_SCOPE=server
	fi
	CODEX_PEER_BOUND_TOKEN=$(fetch_peer_bound_codex_relay_token \
		"$CODEX_TOKEN_MINT_URL" \
		"$TELCLAUDE_MCP_RELAY_TOKEN" \
		"$CODEX_TOKEN_SCOPE" \
		"${TELCLAUDE_HERMES_MCP_STARTUP_WAIT_SECONDS:-300}")

	umask 077
	cat > "${HERMES_HOME}/config.yaml" <<EOF
model:
  provider: openai-codex
  default: ${CODEX_MODEL}
  api_mode: codex_responses
  openai_runtime: auto
skills:
  creation_nudge_interval: 0${SKILLS_EXTERNAL_DIRS_BLOCK}
platform_toolsets:
  api_server:
    - todo
    - skills
    - telclaudeRelay
agent:
  disabled_toolsets:
    - terminal
    - process
    - code_execution
    - file
    - vision
    - browser
    - cronjob
    - delegation
    - memory
    - session_search
    - skill_manage
    - image_gen
    - web
    - x_search
    - tts
    - video
    - video_gen
    - moa
    - messaging
    - send_message
    - context_engine
    - clarify
    - homeassistant
    - spotify
    - discord
    - discord_admin
    - yuanbao
    - computer_use
    - feishu_doc
    - feishu_drive
mcp_servers:
  telclaudeRelay:
    type: http
    url: ${TELCLAUDE_MCP_URL}
    headers:
      Authorization: "Bearer \${TELCLAUDE_HERMES_MCP_RELAY_TOKEN}" # gitleaks:allow -- env reference, not a literal bearer token
    enabled: true
    timeout: 120
    connect_timeout: 60
    supports_parallel_tool_calls: false
    tools:
      include:
        - tc_provider_read
        - tc_provider_prepare_write
        - tc_provider_execute_write
        - tc_memory_search
        - tc_memory_write
        - tc_attachment_get
        - tc_outbound_prepare
        - tc_outbound_execute
        - tc_audit_note
        - tc_web_fetch
        - tc_web_search
        - tc_image_generate
        - tc_tts
        - tc_skill_request
        - tc_schedule_create
        - tc_schedule_list
        - tc_schedule_cancel
        - tc_schedule_update
        - tc_browse
        - tc_browse_act
        - tc_browse_act_prepare
        - tc_browse_act_execute
        - tc_github_list_repos
        - tc_github_list_refs
        - tc_github_get_tree
        - tc_github_read_file
      exclude: []
      resources: false
      prompts: false
    sampling:
      enabled: false
EOF
	cat > "${HERMES_HOME}/secret-manifest.json" <<'EOF'
{
  "schemaVersion": 1,
  "rawCredentialPolicy": "relay-owned-only",
  "relayTokenBinding": "run-peer-bound",
  "mcpTransportTokenBinding": "runtime-env-reference",
  "mcpTransportTokenLocation": "process-env:not-HERMES_HOME",
  "remainingRuntimeTokenCustody": "openai-codex-auth-store-peer-bound-compat"
}
EOF
	tmp_auth="${HERMES_HOME}/auth.json.tmp.$$"
	cat > "$tmp_auth" <<EOF
{
  "version": 1,
  "active_provider": "openai-codex",
  "suppressed_sources": {
    "openai-codex": [
      "device_code"
    ]
  },
  "providers": {
    "openai-codex": {
      "auth_mode": "telclaude-relay",
      "last_refresh": "1970-01-01T00:00:00.000Z"
    }
  },
  "credential_pool": {
    "openai-codex": [
      {
        "id": "telclaude-relay",
        "label": "Telclaude OpenAI Codex relay",
        "auth_type": "api_key",
        "priority": 0,
        "source": "manual:telclaude-relay",
        "access_token": "${CODEX_PEER_BOUND_TOKEN}",
        "base_url": "http://telclaude:8790/v1/openai-codex-proxy"
      }
    ]
  }
}
EOF
	mv "$tmp_auth" "${HERMES_HOME}/auth.json"
	if [ "$(id -u)" = "0" ]; then
		chown "0:$HERMES_RUNTIME_GID" \
			"${HERMES_HOME}/config.yaml" \
			"${HERMES_HOME}/secret-manifest.json" \
			"${HERMES_HOME}/auth.json"
		chmod 0440 \
			"${HERMES_HOME}/config.yaml" \
			"${HERMES_HOME}/secret-manifest.json" \
			"${HERMES_HOME}/auth.json"
	else
		chmod 600 "${HERMES_HOME}/config.yaml" "${HERMES_HOME}/secret-manifest.json" "${HERMES_HOME}/auth.json"
	fi
	assert_generated_profile_omits_token "$TELCLAUDE_MCP_RELAY_TOKEN" "Hermes MCP relay transport token"
	unset CODEX_PEER_BOUND_TOKEN CODEX_TOKEN_SCOPE CODEX_TOKEN_MINT_URL TELCLAUDE_MCP_RELAY_TOKEN

	if [ "$PROFILE_ONLY" = "1" ]; then
		printf 'telclaude hermes contained entrypoint: profile provisioned at %s\n' "$HERMES_HOME"
		exit 0
	fi

	wait_for_telclaude_mcp_relay telclaude 8793 "${TELCLAUDE_HERMES_MCP_STARTUP_WAIT_SECONDS:-300}"
fi

if [ "$(id -u)" = "0" ]; then
	command -v setpriv >/dev/null 2>&1 || die "setpriv is required to drop privileges"
	exec setpriv \
		--reuid="$HERMES_RUNTIME_UID" \
		--regid="$HERMES_RUNTIME_GID" \
		--clear-groups \
		--bounding-set=-all \
		--inh-caps=-all \
		--ambient-caps=-all \
		/opt/hermes/hermes "$@"
fi

exec /opt/hermes/hermes "$@"
