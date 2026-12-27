import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const repoRoot = path.resolve(import.meta.dirname, "../..");

// Runs the real docker/init-firewall.sh and docker/firewall-refresh.sh. Only the
// commands that touch the kernel, DNS or the clock are stubs. They are shell functions,
// because a new process for each call makes the tests slow. The scripts are copied, so
// that /run and /tmp paths point into the test directory.
const STUBS = {
	iptables: `
case "$1 $2" in
	"-F TELCLAUDE_ALLOW"|"-N TELCLAUDE_ALLOW") : > "$STATE/allow" ;;
	"-F OUTPUT") : > "$STATE/output" ;;
	"-A TELCLAUDE_ALLOW") shift 2; echo "$*" >> "$STATE/allow" ;;
	"-A OUTPUT") shift 2; echo "$*" >> "$STATE/output" ;;
esac`,
	// One bad line rejects the whole input, like the real command.
	"iptables-restore": `
[ "$1" = "--noflush" ] || exit 1
read -r table && [ "$table" = "*filter" ] || exit 1
read -r chain && [ "$chain" = ":TELCLAUDE_ALLOW - [0:0]" ] || exit 1
valid='^-A TELCLAUDE_ALLOW (-d [0-9./]+( -p tcp --dport [0-9]+)? -j ACCEPT)$'
rules=()
while IFS= read -r line; do
	if [ "$line" = "COMMIT" ]; then
		if IFS= read -r line; then exit 2; fi
		: > "$STATE/allow"
		for rule in "\${rules[@]}"; do echo "$rule" >> "$STATE/allow"; done
		exit 0
	fi
	[[ "$line" =~ $valid ]] || exit 2
	rules+=("\${BASH_REMATCH[1]}")
done
exit 1`,
	// Records how many allow rules and which last fixed rule are active at each lookup.
	getent: `
rules=0; while read -r _; do rules=$((rules + 1)); done < "$STATE/allow"
while read -r line; do last="$line"; done < "$STATE/output"
echo "$2 $rules $last" >> "$STATE/lookups"
while read -r name ip; do [ "$name" = "$2" ] && echo "$ip STREAM $2"; done < "$STATE/dns"`,
	// No waiting. DNS comes back on the third sleep; the fourth one stops the daemon.
	sleep: `
echo "$1" >> "$STATE/sleeps"
local count=0; while read -r _; do count=$((count + 1)); done < "$STATE/sleeps"
if [ "$count" -eq 3 ]; then echo "$(<"$STATE/dns-later")" > "$STATE/dns"; fi
[ "$count" -lt 4 ]`,
	ip: "return 0",
};

describe("docker firewall scripts", { timeout: 20_000 }, () => {
	let dir: string;

	const file = (name: string) => path.join(dir, name);
	const lines = (name: string) => fs.readFileSync(file(name), "utf8").split("\n").filter(Boolean);
	const setDns = (records: string[], name = "dns") =>
		fs.writeFileSync(file(name), records.map((record) => `${record}\n`).join(""));
	const setDomains = (domains: string[]) =>
		fs.writeFileSync(
			file("allowed-domains.generated.sh"),
			`ALLOWED_DOMAINS=(${domains.map((domain) => `"${domain}"`).join(" ")})\n`,
		);

	function run(script: string, args: string[] = [], env: Record<string, string> = {}) {
		const result = spawnSync("bash", [file(script), ...args], {
			cwd: repoRoot,
			encoding: "utf8",
			timeout: 15_000,
			env: {
				PATH: process.env.PATH,
				BASH_ENV: file("stubs.sh"),
				STATE: dir,
				TELCLAUDE_FIREWALL: "1",
				TELCLAUDE_FIREWALL_RETRY_COUNT: "1",
				TELCLAUDE_INTERNAL_HOSTS: "telclaude",
				TELCLAUDE_CONFIG: file("telclaude.json"),
				...env,
			},
		});
		return { status: result.status, output: `${result.stdout}${result.stderr}` };
	}

	beforeEach(() => {
		// Not "telclaude-firewall-": on Linux the path would match the /tmp replacement below.
		dir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-fw-test-"));
		fs.writeFileSync(
			file("stubs.sh"),
			Object.entries(STUBS)
				.map(([name, body]) => `${name}() {\n${body}\n}\n`)
				.join(""),
		);
		for (const script of ["init-firewall.sh", "firewall-refresh.sh"]) {
			const source = fs
				.readFileSync(path.join(repoRoot, "docker", script), "utf8")
				.replaceAll("/run/telclaude", file("run"))
				.replaceAll("/tmp/telclaude-firewall", file("last-addresses"));
			fs.writeFileSync(file(script), source, { mode: 0o755 });
		}
		for (const name of ["allow", "output", "lookups", "sleeps"]) {
			fs.writeFileSync(file(name), "");
		}
		setDomains(["api.telegram.org", "api.openai.com", "old.example.com"]);
		setDns([
			"telclaude 172.18.0.2",
			"api.telegram.org 149.154.166.110",
			"api.openai.com 104.18.6.192",
			"old.example.com 93.184.216.34",
		]);
	});

	afterEach(() => {
		fs.rmSync(dir, { recursive: true, force: true });
	});

	it("keeps the allow rules through a refresh while DNS fails", () => {
		expect(run("init-firewall.sh").status).toBe(0);
		expect(lines("allow")).toHaveLength(4);
		const output = lines("output");
		fs.writeFileSync(file("lookups"), "");

		// Telegram and the relay fail, OpenAI moved, and one name left the list.
		setDomains(["api.telegram.org", "api.openai.com"]);
		setDns(["api.openai.com 104.18.7.192", "api.openai.com 10.0.0.9"]);
		run("init-firewall.sh", ["--refresh-only"]);
		// The kept addresses survive a second failed refresh too.
		run("init-firewall.sh", ["--refresh-only"]);

		expect(lines("allow")).toEqual([
			"-d 172.18.0.2 -j ACCEPT",
			"-d 149.154.166.110 -j ACCEPT",
			"-d 104.18.7.192 -j ACCEPT",
		]);
		// No lookup ran while the chain was empty or half full.
		const activeRules = lines("lookups").map((line) => Number(line.split(" ")[1]));
		expect(activeRules).toEqual([4, 4, 4, 3, 3, 3]);
		// A refresh never touches the fixed chain; its order is the security boundary.
		expect(lines("output")).toEqual(output);
		const position = (rule: string) => output.indexOf(rule);
		expect(position("-d 169.254.169.254 -j DROP")).toBeGreaterThan(-1);
		expect(position("-d 169.254.169.254 -j DROP")).toBeLessThan(position("-j TELCLAUDE_ALLOW"));
		expect(position("-j TELCLAUDE_ALLOW")).toBeLessThan(position("-d 10.0.0.0/8 -j DROP"));
		expect(output.at(-1)).toBe("-j DROP");
	});

	it("starts closed and names the domains that have no rule when DNS is down", () => {
		setDns(["telclaude 172.18.0.2"]);

		const { status, output } = run("init-firewall.sh");

		// The relay needs exit 0 and the sentinel to start.
		expect(status).toBe(0);
		expect(output).not.toContain("allowed: 3 domains");
		const missing = "no allow rule for: api.telegram.org api.openai.com old.example.com";
		expect(output).toContain(missing);
		expect(fs.readFileSync(file("run/firewall-active"), "utf8")).toContain(missing);
		// Default deny is in place before the first lookup.
		expect(lines("lookups").every((line) => line.endsWith(" -j DROP"))).toBe(true);
	});

	it("retries soon after a start without DNS, then goes back to the hourly refresh", () => {
		setDns([]);
		setDomains(["api.telegram.org"]);
		expect(run("init-firewall.sh").status).toBe(0);
		expect(fs.existsSync(file("run/firewall-active"))).toBe(true);
		fs.writeFileSync(file("sleeps"), "");
		setDns(["telclaude 172.18.0.2", "api.telegram.org 149.154.166.110"], "dns-later");

		run("firewall-refresh.sh");

		expect(lines("sleeps")).toEqual(["5", "10", "20", "3600"]);
		expect(lines("allow")).toContain("-d 149.154.166.110 -j ACCEPT");
	});

	it("rebuilds internal and private endpoint rules in permissive mode", () => {
		fs.writeFileSync(
			file("telclaude.json"),
			JSON.stringify({
				security: {
					network: {
						privateEndpoints: [
							{ label: "gone", host: "gone.internal" },
							{ label: "ha", host: "ha.internal", ports: [8123] },
							{ label: "v6", cidr: "fd00::/8" },
							{ label: "lan", cidr: "192.168.1.0/24" },
						],
					},
				},
			}),
		);
		setDns(["telclaude 172.18.0.2", "ha.internal 192.168.7.5"]);
		const env = { TELCLAUDE_NETWORK_MODE: "permissive" };

		expect(run("init-firewall.sh", [], env).status).toBe(0);
		setDns(["telclaude 172.18.0.3", "ha.internal 192.168.7.5"]);
		run("init-firewall.sh", ["--refresh-only"], env);

		expect(lines("allow")).toEqual([
			"-d 172.18.0.3 -j ACCEPT",
			"-d 192.168.7.5 -p tcp --dport 8123 -j ACCEPT",
			"-d 192.168.1.0/24 -p tcp --dport 80 -j ACCEPT",
			"-d 192.168.1.0/24 -p tcp --dport 443 -j ACCEPT",
		]);
		expect(lines("output").at(-1)).toBe("-j ACCEPT");
		expect(lines("lookups").some((line) => line.startsWith("api."))).toBe(false);
	});
});
