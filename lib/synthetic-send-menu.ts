import { svgIcon } from './svg-icon';

export interface SendMenuAction {
	label: string;
	icon: string;
	run: () => void;
	dividerBefore?: boolean;
}

let activeMenu: (() => void) | null = null;

export function createSyntheticSendMenu(sendButton: HTMLElement, chevronIcon: string, actions: () => SendMenuAction[], existingDropdown?: HTMLElement | null): {
	dropdown: HTMLElement;
	align: () => void;
	openNative: () => void;
	dispose: () => void;
} {
	const host = document.createElement('span');
	host.setAttribute('data-onion-control', 'send-options');
	const yandex = /^mail\.yandex\.(?:com|ru)$/.test(location.hostname);
	const zoho = /^mail\.zoho\.(?:com|eu)$/.test(location.hostname);
	const tuta = location.hostname === 'app.tuta.com';
	const fastmail = location.hostname === 'app.fastmail.com';
	host.style.cssText = yandex
		? 'display:inline-flex;align-items:stretch;flex:none;position:relative;z-index:1'
		: zoho
			? 'display:inline-flex;align-items:center;flex:none;vertical-align:middle;position:relative;z-index:1'
		: tuta
			? 'display:inline-flex;align-items:center;flex:none;margin-left:8px;position:relative;z-index:1'
		: fastmail
			? 'display:inline-flex;align-items:center;flex:none;margin-left:8px;position:relative;z-index:1'
		: 'display:inline-flex;align-items:center;flex:none;vertical-align:middle;margin-left:-8px;position:relative;z-index:1';
	const root = existingDropdown ? null : host.attachShadow({ mode: 'closed' });
	const dropdown = existingDropdown || document.createElement('button');
	if (!existingDropdown) {
		(dropdown as HTMLButtonElement).type = 'button';
		dropdown.setAttribute('aria-label', 'Onion Email send options');
		dropdown.setAttribute('aria-haspopup', 'menu');
		dropdown.setAttribute('aria-expanded', 'false');
		dropdown.append(svgIcon(chevronIcon));
	}
	const originalExpanded = dropdown.getAttribute('aria-expanded');
	const nativeStyle = getComputedStyle(sendButton);
	let background = nativeStyle.backgroundColor;
	const beforeStyle = getComputedStyle(sendButton, '::before');
	if (background === 'rgba(0, 0, 0, 0)' || background === 'transparent') background = beforeStyle.backgroundColor;
	for (let ancestor = sendButton.parentElement, depth = 0; ancestor && depth < 3 && (background === 'rgba(0, 0, 0, 0)' || background === 'transparent'); ancestor = ancestor.parentElement, depth++) {
		background = getComputedStyle(ancestor).backgroundColor;
	}
	if (background === 'rgba(0, 0, 0, 0)' || background === 'transparent') background = '#f5f5f7';
	const radius = nativeStyle.borderRadius === '0px' ? beforeStyle.borderRadius : nativeStyle.borderRadius;
	const height = zoho ? sendButton.getBoundingClientRect().height : Math.max(32, Math.round(sendButton.getBoundingClientRect().height));
	if (!existingDropdown) dropdown.style.cssText = tuta
		? `display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;min-width:28px;height:${height}px;padding:0 4px;border:0;border-radius:0;background:transparent;color:${nativeStyle.color};font:${nativeStyle.font};cursor:pointer`
		: `display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;min-width:34px;height:${height}px;padding:0 9px;border:${nativeStyle.border};border-left:1px solid color-mix(in srgb,currentColor 20%,transparent);border-radius:${yandex ? '0' : `0 ${radius} ${radius} 0`};background:${background};color:${nativeStyle.color};font:${nativeStyle.font};cursor:pointer`;
	const chevron = existingDropdown ? null : dropdown.querySelector<SVGElement>('svg');
	chevron?.setAttribute('style', 'display:block;width:15px;height:15px;stroke:currentColor;transition:transform 150ms ease');
	if (tuta) {
		const divider = document.createElement('span');
		divider.style.cssText = 'display:block;flex:none;width:1px;height:22px;margin-right:7px;background:color-mix(in srgb,currentColor 35%,transparent)';
		dropdown.prepend(divider);
	}
	root?.append(dropdown);
	const originalSendStyle = zoho ? sendButton.style.cssText : null;
	if (zoho) {
		sendButton.style.borderRight = '0';
		sendButton.style.borderTopRightRadius = '0';
		sendButton.style.borderBottomRightRadius = '0';
	}
	const fastmailSchedule = fastmail && sendButton.matches('button.s-send')
		? sendButton.parentElement?.querySelector<HTMLElement>('button.v-MenuButton.v-Button--mergeLeft')
		: null;
	if (!existingDropdown) (fastmailSchedule || sendButton).after(host);
	const wrapper = yandex ? sendButton.parentElement : null;
	const originalWrapperStyle = wrapper?.style.cssText;
	if (wrapper) wrapper.style.cssText += `;display:inline-flex;align-items:stretch;vertical-align:middle;height:${height}px;background:${background};border-radius:${radius};overflow:hidden`;
	let topOffset = 0;
	const align = () => {
		if (wrapper || existingDropdown) return;
		if (tuta) host.style.marginLeft = sendButton.dataset.onionPrimarySend ? '0px' : '8px';
		const difference = sendButton.getBoundingClientRect().top - host.getBoundingClientRect().top;
		if (Math.abs(difference) <= 0.5) return;
		topOffset += difference;
		host.style.transform = `translateY(${topOffset}px)`;
	};
	let menuHost: HTMLElement | null = null;
	const close = () => {
		menuHost?.remove();
		menuHost = null;
		if (originalExpanded === null) dropdown.removeAttribute('aria-expanded');
		else dropdown.setAttribute('aria-expanded', originalExpanded);
		if (chevron) chevron.style.transform = '';
		if (activeMenu === close) activeMenu = null;
	};
	const outside = (event: Event) => {
		if (!menuHost || event.composedPath().includes(existingDropdown || host) || event.composedPath().includes(menuHost)) return;
		close();
	};
	let suppressEscapeRelease = false;
	const escape = (event: KeyboardEvent) => {
		if (event.key !== 'Escape' || !menuHost) return;
		suppressEscapeRelease = true;
		event.preventDefault();
		event.stopImmediatePropagation();
		close();
		dropdown.focus();
	};
	const escapeRelease = (event: KeyboardEvent) => {
		if (event.key !== 'Escape' || !suppressEscapeRelease) return;
		suppressEscapeRelease = false;
		event.preventDefault();
		event.stopImmediatePropagation();
	};
	document.addEventListener('pointerdown', outside, true);
	window.addEventListener('keydown', escape, true);
	window.addEventListener('keyup', escapeRelease, true);
	const open = () => {
		activeMenu?.();
		menuHost = document.createElement('div');
		menuHost.setAttribute('data-onion-control', 'send-options-menu');
		menuHost.style.cssText = 'position:fixed;left:0;top:0;z-index:2147483646;visibility:hidden';
		const menuRoot = menuHost.attachShadow({ mode: 'closed' });
		const menu = document.createElement('div');
		menu.setAttribute('role', 'menu');
		menu.setAttribute('aria-label', 'Onion Email send options');
		menu.style.cssText = 'box-sizing:border-box;min-width:208px;padding:5px;background:#fff;color:#24242b;border:1px solid #e4e4e8;border-radius:10px;box-shadow:0 8px 28px #0003;font:14px/1.35 system-ui,-apple-system,sans-serif';
		for (const action of actions()) {
			if (action.dividerBefore) {
				const divider = document.createElement('div');
				divider.style.cssText = 'height:1px;margin:5px 4px;background:#e7e7eb';
				menu.append(divider);
			}
			const item = document.createElement('button');
			item.type = 'button';
			item.setAttribute('role', 'menuitem');
			item.setAttribute('aria-label', action.label);
			item.style.cssText = 'display:flex;align-items:center;gap:11px;box-sizing:border-box;width:100%;min-height:38px;padding:8px 10px;border:0;border-radius:7px;background:transparent;color:inherit;text-align:left;font:inherit;cursor:pointer';
			item.append(svgIcon(action.icon));
			item.querySelector('svg')?.setAttribute('style', 'display:block;flex:none;width:17px;height:17px;color:#5d5d68');
			const title = document.createElement('span');
			title.textContent = action.label;
			item.append(title);
			item.addEventListener('pointerenter', () => { item.style.background = '#f4f4f6'; });
			item.addEventListener('pointerleave', () => { item.style.background = 'transparent'; });
			item.addEventListener('click', (event) => {
				event.preventDefault();
				event.stopPropagation();
				close();
				action.run();
			});
			menu.append(item);
		}
		menuRoot.append(menu);
		document.body.append(menuHost);
		const trigger = dropdown.getBoundingClientRect();
		const bounds = menu.getBoundingClientRect();
		menuHost.style.left = `${Math.max(8, Math.min(window.innerWidth - bounds.width - 8, trigger.right - bounds.width))}px`;
		menuHost.style.top = `${trigger.top >= bounds.height + 8 ? trigger.top - bounds.height - 6 : trigger.bottom + 6}px`;
		menuHost.style.visibility = 'visible';
		dropdown.setAttribute('aria-expanded', 'true');
		if (chevron) chevron.style.transform = 'rotate(180deg)';
		activeMenu = close;
		menu.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
	};
	let openingNative = false;
	const stopNativePointer = (event: Event) => {
		if (!existingDropdown || openingNative) return;
		event.preventDefault();
		event.stopImmediatePropagation();
	};
	const onDropdownClick = (event: MouseEvent) => {
		if (openingNative) return;
		if (existingDropdown) {
			event.preventDefault();
			event.stopImmediatePropagation();
		}
		if (menuHost) close(); else open();
	};
	if (existingDropdown) {
		dropdown.addEventListener('pointerdown', stopNativePointer, true);
		dropdown.addEventListener('mousedown', stopNativePointer, true);
		dropdown.addEventListener('pointerup', stopNativePointer, true);
		dropdown.addEventListener('mouseup', stopNativePointer, true);
	}
	dropdown.addEventListener('click', onDropdownClick, Boolean(existingDropdown));
	return {
		dropdown,
		align,
		openNative: () => {
			if (!existingDropdown) return;
			openingNative = true;
			try { existingDropdown.click(); }
			finally { openingNative = false; }
		},
		dispose: () => { close(); dropdown.removeEventListener('click', onDropdownClick, Boolean(existingDropdown)); if (existingDropdown) { dropdown.removeEventListener('pointerdown', stopNativePointer, true); dropdown.removeEventListener('mousedown', stopNativePointer, true); dropdown.removeEventListener('pointerup', stopNativePointer, true); dropdown.removeEventListener('mouseup', stopNativePointer, true); } document.removeEventListener('pointerdown', outside, true); window.removeEventListener('keydown', escape, true); window.removeEventListener('keyup', escapeRelease, true); if (!existingDropdown) host.remove(); if (originalSendStyle !== null) sendButton.style.cssText = originalSendStyle; if (wrapper && originalWrapperStyle !== undefined) wrapper.style.cssText = originalWrapperStyle; },
	};
}
