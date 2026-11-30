import { send } from './client';

type CodedError = Error & { code?: string };

function needsPassphrase(error: unknown): error is CodedError {
	return error instanceof Error && (error as CodedError).code === 'PASSPHRASE_REQUIRED';
}

function ask(form: HTMLFormElement, message: string): Promise<string | null> {
	const input = form.querySelector<HTMLInputElement>('input[type="password"]')!;
	const description = form.querySelector<HTMLElement>('[data-passphrase-message]')!;
	const cancel = form.querySelector<HTMLButtonElement>('[data-passphrase-cancel]')!;
	description.textContent = message;
	form.hidden = false;
	input.focus();
	return new Promise((resolve) => {
		function finish(value: string | null): void {
			input.value = '';
			form.hidden = true;
			form.removeEventListener('submit', submit);
			cancel.removeEventListener('click', cancelPrompt);
			resolve(value);
		}
		function submit(event: Event): void {
			event.preventDefault();
			if (input.value) finish(input.value);
		}
		function cancelPrompt(): void { finish(null); }
		form.addEventListener('submit', submit);
		cancel.addEventListener('click', cancelPrompt);
	});
}

export async function decryptWithPassphrase(text: string, form: HTMLFormElement): Promise<string> {
	let failure: unknown;
	try { return await send<string>({ type: 'decrypt', text }); }
	catch (error) { failure = error; }
	if (!needsPassphrase(failure)) throw failure;
	for (let attempt = 0; attempt < 3; attempt++) {
		let passphrase = await ask(form, (failure as Error).message);
		if (passphrase === null) throw new Error('Decryption cancelled.');
		try { return await send<string>({ type: 'decrypt', text, passphrase }); }
		catch (error) {
			failure = error;
			if (!needsPassphrase(error)) throw error;
		} finally { passphrase = ''; }
	}
	throw new Error('Passphrase was not accepted after three attempts.');
}
