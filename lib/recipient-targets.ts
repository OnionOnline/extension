export function recipientTargets(recipients: string[], selection: string): string[] {
	const unique = [...new Set(recipients.map((email) => email.toLowerCase()))];
	if (!unique.length) throw new Error('Enter a recipient email address before encrypting.');
	if (selection === 'primary') return unique.slice(0, 1);
	const email = selection.startsWith('email:') ? selection.slice(6).toLowerCase() : '';
	if (unique.includes(email)) return [email];
	throw new Error('Choose a recipient from the current draft.');
}

export function recipientAccessNote(recipients: string[], selection: string): string {
	if (recipients.length < 2) return '';
	const target = recipientTargets(recipients, selection)[0];
	return `Only ${target} will have a matching recipient key. Other recipients cannot decrypt this message unless they also hold that private key.`;
}
