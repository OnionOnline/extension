import { send } from '../lib/client';
import { gmailComposeLink } from '../lib/compose-link';

function notice(message: string, error = false): void {
	const show = () => {
		const host = document.createElement('div');
		host.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647';
		const root = host.attachShadow({ mode: 'closed' });
		const box = document.createElement('div');
		box.textContent = message;
		box.style.cssText = `max-width:360px;padding:11px 14px;border-radius:8px;background:${error ? '#8d1c23' : '#24242b'};color:white;box-shadow:0 6px 20px #0004;font:600 13px/1.4 system-ui`;
		root.append(box);
		document.body.append(host);
		setTimeout(() => host.remove(), 10000);
	};
	if (document.body) show();
	else document.addEventListener('DOMContentLoaded', show, { once: true });
}

export default defineContentScript({
	matches: ['https://mail.google.com/*'],
	runAt: 'document_start',
	main() {
		const compose = gmailComposeLink(location.href);
		if (!compose) return;
		history.replaceState(history.state, '', compose.cleanUrl);
		void send<{ email: string; fingerprint: string; source: string }[]>({
			type: 'registerComposeKey', url: compose.keyUrl, recipients: compose.recipients,
		}).then((keys) => {
			notice(`Onion Email loaded linked key for ${keys.map((key) => key.email).join(', ')} · ${keys[0]!.fingerprint.slice(-16)}`);
		}).catch((error) => notice(`Onion Email could not load linked key: ${error instanceof Error ? error.message : String(error)}`, true));
	},
});
