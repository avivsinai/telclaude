import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(import.meta.dirname, "../..");

function readProfile(name: string): string {
	return fs.readFileSync(path.join(repoRoot, "docker/apparmor", name), "utf8");
}

function profileRules(profile: string): string {
	return profile
		.split("\n")
		.filter((line) => !line.trim().startsWith("#"))
		.join("\n");
}

describe("Vault AppArmor profile", () => {
	it("grants read on the /data directory inode itself, not just its contents", () => {
		const rules = profileRules(readProfile("telclaude-vault"));

		// writeVault fsyncs the parent directory after an atomic rename by
		// opening it O_RDONLY (src/vault-daemon/store.ts). /data/** matches the
		// contents of /data but not the directory inode, so without an explicit
		// rule the open is denied and every mutation returns an error after the
		// data has already persisted (kernel audit: profile=telclaude-vault
		// operation=open name="/data/" denied_mask="r").
		expect(rules).toContain("/data/ r,");
		expect(rules).toContain("/data/** rwk,");
	});
});
