import { send } from '../../lib/client';
import type { RecipientKey } from '../../lib/types';

const status = document.querySelector<HTMLElement>('#status')!;
const container = document.querySelector<HTMLElement>('#keys')!;

async function init(): Promise<void> {
	try {
		const keys = await send<RecipientKey[]>({ type: 'siteKey', id: location.hash.slice(1) });
		if (!keys.length) throw new Error('No usable OpenPGP public key found at this URL.');
		status.textContent = `${keys.length} public key${keys.length === 1 ? '' : 's'} found. Compare each fingerprint with the owner through another channel.`;
		for (const key of keys) {
			const card = document.createElement('section');
			const heading = document.createElement('h2');
			heading.textContent = key.label || 'OpenPGP public key';
			const source = document.createElement('p');
			source.textContent = `Source: ${key.server}`;
			const fingerprint = document.createElement('code');
			fingerprint.textContent = key.fingerprint;
			card.append(heading, source, fingerprint);
			if (key.emails.length) {
				const addresses = document.createElement('p');
				addresses.textContent = `Email addresses: ${key.emails.join(', ')}`;
				card.append(addresses);
			}
			container.append(card);
		}
	} catch (error) { status.textContent = error instanceof Error ? error.message : String(error); }
}

void init();
