import { browser } from 'wxt/browser';
import type { Request, Response } from './types';

export async function send<T>(request: Request): Promise<T> {
	let reply: Response;
	try {
		reply = await browser.runtime.sendMessage(request) as Response;
	} catch (cause) {
		const message = cause instanceof Error ? cause.message : String(cause);
		if (/extension context invalidated|context has been invalidated/i.test(message)) {
			const error = new Error('The extension was updated or reloaded. Save your draft, reload this mail tab, then try again.') as Error & { code?: string };
			error.code = 'EXTENSION_CONTEXT_INVALIDATED';
			throw error;
		}
		throw cause;
	}
	if (!reply?.ok) {
		const message = reply?.error === 'Unknown request.'
			? 'The extension background is an older version. Save your draft, reload the extension in chrome://extensions, then reload this mail tab.'
			: reply?.error || 'Extension background is unavailable.';
		const error = new Error(message) as Error & { code?: string };
		error.code = reply?.code;
		throw error;
	}
	return reply.data as T;
}
