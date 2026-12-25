import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(import.meta.dirname, "../..");
const read = (file: string) => fs.readFileSync(path.join(repoRoot, file), "utf8");

// Docker's rules: patterns start at the context root, `**/` matches any depth, a
// pattern also covers everything below a directory, and the last match wins.
const rules = read(".dockerignore")
	.split("\n")
	.map((line) => line.trim())
	.filter((line) => line && !line.startsWith("#"))
	.map((line) => {
		const source = line
			.replace(/^!/, "")
			.replace(/^\/|\/$/g, "")
			.split(/(\*\*\/|\*)/)
			.map((part) => {
				if (part === "**/") return "(?:.*/)?";
				if (part === "*") return "[^/]*";
				return part.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
			})
			.join("");
		return { keep: line.startsWith("!"), regex: new RegExp(`^${source}(?:/|$)`) };
	});

function isInContext(file: string): boolean {
	return rules.findLast((rule) => rule.regex.test(file))?.keep ?? true;
}

describe("Docker build context", () => {
	it("excludes env files and private config at every depth", () => {
		const names = [
			".env",
			".env.production",
			"prod.env",
			"prod.env.local",
			"telclaude.json",
			"telclaude-private.json",
			"telclaude.runtime.json",
			"docker-compose.override.yml",
		];
		const files = ["", "docker/", "a/b/"].flatMap((dir) => names.map((name) => dir + name));

		expect(files.filter(isInContext)).toEqual([]);
	});

	it("keeps every repository file that a Dockerfile copies", () => {
		const sources = fs
			.readdirSync(path.join(repoRoot, "docker"))
			.filter((name) => name.startsWith("Dockerfile"))
			.flatMap((name) => [...read(`docker/${name}`).matchAll(/^COPY (.+)$/gm)])
			.map(([, args]) => args.split(/\s+/))
			// From another stage, only /build/<path> can come from the context.
			.flatMap((args) => {
				const paths = args.filter((arg) => !arg.startsWith("--")).slice(0, -1);
				return args.some((arg) => arg.startsWith("--from="))
					? paths.filter((p) => p.startsWith("/build/")).map((p) => p.slice("/build/".length))
					: paths;
			})
			// Made inside the build stage, or the whole context.
			.filter((source) => ![".", "dist", "node_modules", ".revision"].includes(source));

		expect(sources).toEqual(
			expect.arrayContaining([".npmrc", "package.json", "src", "docker/entrypoint.sh"]),
		);
		const needed = [
			...sources,
			// `pnpm run build` reads these after `COPY . .`.
			"tsconfig.json",
			"src/index.ts",
			"docker/telclaude.json.example",
			"docker/telclaude-private.json.example",
		];
		expect(needed.filter((file) => !fs.existsSync(path.join(repoRoot, file)))).toEqual([]);
		expect(needed.filter((file) => !isInContext(file))).toEqual([]);
	});
});
