import { startContent } from './content';

export default defineContentScript({
	matches: ['https://www-mail.icloud-sandbox.com/applications/mail2-message/*'],
	allFrames: true,
	runAt: 'document_idle',
	main: startContent,
});
