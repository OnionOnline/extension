import type { KeySource } from './types';

export const KEY_SOURCES: KeySource[] = ['local', 'key-parameter', 'attachment', 'key-servers', 'message-body'];

export const KEY_SOURCE_LABELS: Record<KeySource, string> = {
	local: 'Local lookup',
	'key-parameter': 'mailto: key query parameter',
	attachment: 'Key in attachment',
	'key-servers': 'Key servers',
	'message-body': 'Key URL in message body',
};

export function keyDetectionOrder(value: unknown): KeySource[] {
	if (value === undefined) return [...KEY_SOURCES];
	if (!Array.isArray(value)) throw new Error('Invalid key detection order.');
	const sources = value.filter((item): item is KeySource => KEY_SOURCES.includes(item as KeySource));
	if (sources.length !== value.length || new Set(sources).size !== sources.length || !sources.length) {
		throw new Error('Choose at least one unique key detection source.');
	}
	return sources;
}

export async function firstMatchingSource<T>(order: KeySource[], lookup: (source: KeySource) => Promise<T | null>): Promise<T | null> {
	for (const source of order) {
		const match = await lookup(source);
		if (match !== null) return match;
	}
	return null;
}
