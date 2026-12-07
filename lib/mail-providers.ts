// These are webmail application hosts, not recipient email domains. Keep exact
// host matches so a similarly named site cannot acquire mail compose handling.
export const MAIL_HOSTS = [
	'mail.google.com',
	'outlook.live.com', 'outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft',
	'mail.yahoo.com', 'mail.yahoo.co.jp', 'mail.aol.com',
	'mail.proton.me', 'mail.protonmail.com',
	'mail.yandex.com', 'mail.yandex.ru',
	'mail.gmx.com', 'mail.gmx.net', 'mail.gmx.de',
	'mail.qq.com', 'exmail.qq.com',
	'mail.163.com', 'email.163.com', 'hw.mail.163.com', 'mail.126.com',
	'mail.yeah.net', 'mail.netease.com', 'vip.188.com', 'qiye.163.com',
	'vk.mail.ru', 'mail.rambler.ru', 'mail.timeweb.com', 'web.beget.email',
	'mail.naver.com', 'mail.daum.net', 'mail.zoho.com', 'mail.zoho.eu',
	'app.tuta.com', 'app.fastmail.com', 'app.mailbox.org',
	'mail.infomaniak.com', 'mail.startmail.com',
	'web.de', 'www.web.de', 'mail.com', 'www.mail.com',
	'email.t-online.de', 'messagerie.orange.fr', 'webmail.sfr.fr',
	'mail.freenet.de', 'mail.libero.it', 'mail1.libero.it', 'poczta.wp.pl',
	'mail.sina.cn', 'mail.sina.com.cn', 'mail.sohu.com', 'mail.aliyun.com',
	'mail.10086.cn', 'mail.189.cn', 'mail.21cn.com', 'mail.tom.com', 'mail.263.net',
	'mail.2980.com', 'mail.2925.com',
	'mail.ukr.net', 'mbox.i.ua', 'mail.meta.ua',
	'mail.rediff.com',
] as const;

// These hosts also serve other applications or a public portal.
const MAIL_PATHS: Record<string, readonly string[]> = {
	'www.icloud.com': ['/mail'],
	'icloud.com': ['/mail'],
	'ksuite.infomaniak.com': ['/mail'],
	'posteo.de': ['/webmail'],
	'www.posteo.de': ['/webmail'],
};

const MAIL_HOST_SET = new Set<string>(MAIL_HOSTS);

const FRESHDESK_HOST_SUFFIXES = [
	'myfreshworks.com', 'freshworks.com', 'freshdesk.com',
	'freshchat.com', 'freshcaller.com', 'freshservice.com',
] as const;

export function isFreshdeskUrl(url: URL): boolean {
	if (url.protocol !== 'https:') return false;
	const host = url.hostname.toLowerCase();
	return FRESHDESK_HOST_SUFFIXES.some((suffix) => host.endsWith(`.${suffix}`))
		&& /^\/(?:a\/tickets|helpdesk\/tickets)(?:\/|$)/.test(url.pathname);
}

export function isMailProviderUrl(url: URL): boolean {
	if (url.protocol !== 'https:') return false;
	const host = url.hostname.toLowerCase();
	if (MAIL_HOST_SET.has(host)) return true;
	if (isFreshdeskUrl(url)) return true;
	if (/^f\d+mail\.rediff\.com$/.test(host)) return true;
	const paths = MAIL_PATHS[host];
	if (!paths) return false;
	return paths.some((path) => url.pathname === path || url.pathname.startsWith(`${path}/`));
}

// Roundcube is commonly installed on a customer's own domain. Its core app
// script and mail task marker identify the application without a host allowlist.
export function isRoundcubePage(doc: Document): boolean {
	return doc.body?.classList.contains('task-mail') === true
		&& [...doc.scripts].some((script) => /\/program\/js\/app(?:\.min)?\.js$/.test(script.src ? new URL(script.src, doc.baseURI).pathname : ''));
}

const SEND_LABELS = /^(?:send|senden|enviar|envoyer|invia|inviare|verzenden|versturen|odeslat|odoslať|odošli|wyślij|отправить|надіслати|відправити|发送|發送|寄送|送信|보내기|전송)(?:\b|\s|$)/iu;

export function isSendLabel(label: string): boolean {
	const trimmed = label.trim();
	return !/^send\s+(?:later|options?)\b/i.test(trimmed) && SEND_LABELS.test(trimmed);
}

export function composeActionMode(showOnlyForOnion: boolean, onionRecipientCount: number): 'primary' | 'menu' | 'none' {
	if (!showOnlyForOnion) return 'menu';
	return onionRecipientCount > 0 ? 'primary' : 'none';
}

type MenuBounds = { left: number; right: number; top: number; bottom: number; width: number; height: number };

export function isSendDropdownMenu(trigger: MenuBounds, menu: MenuBounds): boolean {
	if (menu.width <= 80 || menu.width >= 500 || menu.height >= 600) return false;
	const horizontallyNear = menu.left <= trigger.right + 48 && menu.right >= trigger.left - 48;
	const verticalGap = Math.min(Math.abs(menu.bottom - trigger.top), Math.abs(menu.top - trigger.bottom));
	return horizontallyNear && verticalGap <= 48;
}

