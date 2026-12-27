import { createRequire } from "node:module";
import { expect, it } from "vitest";
import { createGoogleAuth } from "../../src/google-services/handler-utils.js";
import { handleCalendar } from "../../src/google-services/handlers/calendar.js";
import { handleContacts } from "../../src/google-services/handlers/contacts.js";
import { handleDrive } from "../../src/google-services/handlers/drive.js";
import { handleGmail } from "../../src/google-services/handlers/gmail.js";

it("loads only the four Google APIs that the handlers use", () => {
	expect(createGoogleAuth("token").credentials).toEqual({ access_token: "token" });
	expect([handleCalendar, handleContacts, handleDrive, handleGmail]).toHaveLength(4);

	const apis = Object.keys(createRequire(import.meta.url).cache).flatMap(
		(file) => file.match(/googleapis\/build\/src\/apis\/(\w+)\/index\.js$/)?.[1] ?? [],
	);
	expect(apis.sort(), "Google API clients in memory").toEqual([
		"calendar",
		"drive",
		"gmail",
		"people",
	]);
});
