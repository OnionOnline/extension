import { browser } from 'wxt/browser';
import { send } from '../../lib/client';

const form = document.querySelector<HTMLFormElement>('#passphrase-form')!;
const input = document.querySelector<HTMLInputElement>('#passphrase')!;
const button = document.querySelector<HTMLButtonElement>('#decrypt-button')!;
const status = document.querySelector<HTMLElement>('#status')!;
const signingKeyField = document.querySelector<HTMLElement>('#signing-key-field')!;
const signingKey = document.querySelector<HTMLSelectElement>('#signing-key')!;
const signingKeyId = document.querySelector<HTMLElement>('#signing-key-id')!;
const signing = location.hash.startsWith('#sign:');
const id = location.hash.slice(signing ? 6 : 1);
let ciphertext = '';
let attempts = 0;
let signerMode: 'sign' | 'encrypt-sign' = 'sign';
let signerFallback = false;

function report(error: unknown): void {
	status.textContent = error instanceof Error ? error.message : String(error);
	status.hidden = false;
}

async function finish(plaintext: string): Promise<void> {
	await send({ type: 'completeViewer', id, plaintext });
	ciphertext = '';
	input.value = '';
	window.close();
	setTimeout(() => {
		void browser.tabs.getCurrent().then((tab) => { if (tab?.id) return browser.tabs.remove(tab.id); }).catch(() => {});
	}, 150);
}

async function init(): Promise<void> {
	try {
		if (signing) {
			signingKey.required = true;
			const signer = await send<{ email: string; identity: string; identities: { fingerprint: string; email: string; keyId: string }[]; fallback: boolean; mode: 'sign' | 'encrypt-sign' }>({ type: 'signerSession', id });
			signerMode = signer.mode;
			signerFallback = signer.fallback;
			document.querySelector<HTMLElement>('#viewer-title')!.textContent = signerMode === 'encrypt-sign' ? 'Sign & Encrypt' : 'Sign message';
			document.querySelector<HTMLElement>('#viewer-intro')!.textContent = signerFallback
				? 'The From address could not be detected. Choose the private key for the address you are sending from. The draft will remain open for review.'
				: signerMode === 'encrypt-sign'
					? 'Enter the passphrase for your From signing key. The signed message will be encrypted for the recipient before replacing the draft body.'
					: 'Enter the passphrase for your local signing key. The signed text will replace the draft body.';
			button.textContent = signerMode === 'encrypt-sign' ? 'Sign & Encrypt' : 'Sign message';
			const emailCounts = new Map<string, number>();
			for (const identity of signer.identities) emailCounts.set(identity.email.toLowerCase(), (emailCounts.get(identity.email.toLowerCase()) || 0) + 1);
			for (const identity of signer.identities) {
				const option = new Option((emailCounts.get(identity.email.toLowerCase()) || 0) > 1 ? `${identity.email} · ${identity.keyId}` : identity.email, identity.fingerprint);
				signingKey.add(option);
			}
			signingKey.value = signer.identity;
			signingKeyId.textContent = `Key ID: ${signer.identity.slice(-16)}`;
			signingKeyField.hidden = false;
			input.required = !signerFallback;
			if (signerFallback) {
				document.querySelector<HTMLLabelElement>('label[for="passphrase"]')!.textContent = 'Passphrase (if needed)';
				input.placeholder = 'Leave blank if this key is unlocked';
			}
			button.disabled = false;
			if (signerFallback) signingKey.focus();
			else input.focus();
			return;
		}
		ciphertext = await send<string>({ type: 'viewerText', id });
		try { await finish(await send<string>({ type: 'decrypt', text: ciphertext })); }
		catch (error) {
			if ((error as Error & { code?: string }).code !== 'PASSPHRASE_REQUIRED') throw error;
			button.disabled = false;
			input.focus();
		}
	} catch (error) { report(error); }
}

form.addEventListener('submit', async (event) => {
	event.preventDefault();
	if ((!ciphertext && !signing) || attempts >= 3) return;
	let passphrase = input.value;
	input.value = '';
	if (!passphrase && !signerFallback) return;
	if (passphrase) attempts++;
	input.disabled = true;
	button.disabled = true;
	button.textContent = signing ? signerMode === 'encrypt-sign' ? 'Signing & encrypting…' : 'Signing…' : 'Decrypting…';
	status.hidden = true;
	try {
		if (signing) {
			await send({ type: 'signWithPassphrase', id, identity: signingKey.value, passphrase });
			input.value = '';
			window.close();
			setTimeout(() => { void browser.tabs.getCurrent().then((tab) => { if (tab?.id) return browser.tabs.remove(tab.id); }).catch(() => {}); }, 150);
		} else await finish(await send<string>({ type: 'decrypt', text: ciphertext, passphrase }));
	} catch (error) {
		report(error);
		if (signing && signerFallback && (error as Error & { code?: string }).code === 'PASSPHRASE_REQUIRED') {
			input.required = true;
			document.querySelector<HTMLLabelElement>('label[for="passphrase"]')!.textContent = 'Passphrase';
			input.placeholder = '';
		}
		if (attempts >= 3) {
			status.textContent = 'Passphrase was not accepted after three attempts. Close this prompt and try again.';
		} else {
			input.disabled = false;
			button.disabled = false;
			input.focus();
		}
	} finally {
		passphrase = '';
		button.textContent = signing ? signerMode === 'encrypt-sign' ? 'Sign & Encrypt' : 'Sign message' : 'Decrypt message';
	}
});

signingKey.addEventListener('change', () => {
	input.value = '';
	attempts = 0;
	status.hidden = true;
	if (signerFallback) {
		input.required = false;
		document.querySelector<HTMLLabelElement>('label[for="passphrase"]')!.textContent = 'Passphrase (if needed)';
		input.placeholder = 'Leave blank if this key is unlocked';
	}
	signingKeyId.textContent = `Key ID: ${signingKey.value.slice(-16)}`;
});

void init();
