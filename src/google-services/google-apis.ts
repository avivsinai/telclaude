/**
 * The Google API clients that this sidecar uses.
 *
 * Import them by path: the googleapis index loads all 340 clients and costs over 100 MB of memory.
 */

import { calendar } from "googleapis/build/src/apis/calendar/index.js";
import { drive } from "googleapis/build/src/apis/drive/index.js";
import { auth, gmail } from "googleapis/build/src/apis/gmail/index.js";
import { people } from "googleapis/build/src/apis/people/index.js";

export const google = { auth, calendar, drive, gmail, people };
