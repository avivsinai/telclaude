import { getDb } from "../storage/db.js";

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * True when this notification was answered or ignored before. The services keep
 * returning old notifications, so a hit also renews the row.
 */
export function wasNotificationHandled(serviceId: string, notificationId: string): boolean {
	const result = getDb()
		.prepare(
			`UPDATE social_handled_notifications SET last_seen_at = ?
			 WHERE service_id = ? AND notification_id = ?`,
		)
		.run(Date.now(), serviceId, notificationId);
	return result.changes > 0;
}

export function markNotificationHandled(serviceId: string, notificationId: string): void {
	getDb()
		.prepare(
			`INSERT OR REPLACE INTO social_handled_notifications
				(service_id, notification_id, last_seen_at) VALUES (?, ?, ?)`,
		)
		.run(serviceId, notificationId, Date.now());
}

export function unmarkNotificationHandled(serviceId: string, notificationId: string): void {
	getDb()
		.prepare(
			"DELETE FROM social_handled_notifications WHERE service_id = ? AND notification_id = ?",
		)
		.run(serviceId, notificationId);
}

/**
 * Delete rows that the service has not returned for 30 days. Call it only after
 * a non-empty fetch was checked: an outage must not make old rows look unused.
 */
export function pruneHandledNotifications(serviceId: string): void {
	getDb()
		.prepare("DELETE FROM social_handled_notifications WHERE service_id = ? AND last_seen_at < ?")
		.run(serviceId, Date.now() - RETENTION_MS);
}
