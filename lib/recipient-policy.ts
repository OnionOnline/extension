export function splitRecipients(recipients: string[]): { onion: string[]; others: string[] } {
	const unique = [...new Set(recipients.map((email) => email.trim().toLowerCase()))];
	return {
		onion: unique.filter((email) => email.endsWith('@onion.email')),
		others: unique.filter((email) => !email.endsWith('@onion.email')),
	};
}
