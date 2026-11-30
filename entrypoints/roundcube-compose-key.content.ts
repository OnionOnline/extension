import { send } from '../lib/client';
import { roundcubeComposeLink } from '../lib/compose-link';
import { isRoundcubePage } from '../lib/mail-providers';

function notice(message: string, error = false): void {
	const host = document.createElement('div');
	host.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647';
	const root = host.attachShadow({ mode: 'closed' });
	const box = document.createElement('div');
	box.textContent = message;
	box.style.cssText = `max-width:360px;padding:11px 14px;border-radius:8px;background:${error ? '#8d1c23' : '#24242b'};color:white;box-shadow:0 6px 20px #0004;font:600 13px/1.4 system-ui`;
	root.append(box);
	document.body.append(host);
	setTimeout(() => host.remove(), 10000);
}

export default defineContentScript({
	matches: ['https://*/*'],
	runAt: 'document_idle',
	main() {
		if (!isRoundcubePage(document) || !document.body.classList.contains('action-compose')) return;
		const compose = roundcubeComposeLink(location.href);
		if (compose) history.replaceState(history.state, '', compose.cleanUrl);
		void send<{ email: string; fingerprint: string; source: string }[] | null>({ type: 'claimRoundcubeComposeKey' })
			.then((keys) => {
				if (keys?.length) notice(`Onion Email loaded linked key for ${keys.map((key) => key.email).join(', ')} · ${keys[0]!.fingerprint.slice(-16)}`);
			})
			.catch((error) => notice(`Onion Email could not load linked key: ${error instanceof Error ? error.message : String(error)}`, true));
	},
});
