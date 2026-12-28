import { send } from '../../lib/client';
import { providerCount, type KeyImportResult, type ProviderReport, type ProviderSettings } from '../../lib/provider-settings';

const select = (name: string) => document.querySelector<HTMLSelectElement>('#' + name)!;
const checkbox = (name: string) => document.querySelector<HTMLInputElement>('#' + name)!;
const preferred = select('provider');
const only = checkbox('only-provider');
const onlyHelp = document.querySelector<HTMLElement>('#only-help')!;
const warning = document.querySelector<HTMLElement>('#provider-warning')!;
const importStatus = document.querySelector<HTMLElement>('#key-import-status')!;
const list = document.querySelector<HTMLElement>('#provider-list')!;
const diagnostics = document.querySelector<HTMLDetailsElement>('#diagnostics')!;
const report = document.querySelector<HTMLElement>('#diagnostic-text')!;
const copy = document.querySelector<HTMLButtonElement>('#copy-diagnostics')!;
let disabled = new Set<string>();
let applications: ProviderReport['providers'] = [];
let importing = false;
let refreshKeys: () => Promise<void>;

function toggleOnly() {
	only.disabled = preferred.value === 'auto';
	if (only.disabled) only.checked = false;
	onlyHelp.textContent = only.disabled ? 'Select a preferred application to turn off fallback.'
		: only.checked ? 'If this application cannot use a key, the operation stops.'
		: 'Other enabled applications can be used if the preferred one cannot use a key.';
	const selected = applications.find(p => p.id === preferred.value);
	warning.hidden = !selected?.available || selected.secretCount !== 0;
	warning.textContent = warning.hidden ? '' : only.checked
		? 'This application has no private keys. Signing and decryption are unavailable with this selection.'
		: 'This application has no private keys. Signing and decryption need a private key in another enabled application.';
	for (const button of list.querySelectorAll<HTMLButtonElement>('button[data-import]')) {
		const id = button.dataset.import!;
		button.disabled = importing || disabled.has(id) || (only.checked && preferred.value !== id);
	}
}

export function initProviders(settings: ProviderSettings, onError: (error: unknown) => void, refresh: () => Promise<void>) {
	refreshKeys = refresh;
	disabled = new Set(settings.disabled);
	preferred.addEventListener('change', toggleOnly);
	only.addEventListener('change', toggleOnly);
	if (settings.preferred !== 'auto') preferred.add(new Option('Saved application', settings.preferred, true, true));
	only.checked = settings.only;
	toggleOnly();
	select('format').value = settings.policy.format;
	checkbox('hardware').checked = settings.policy.hardware;
	for (const mode of ['encryption', 'signatures'] as const) {
		const element = select(mode);
		for (const [value, label] of Object.entries({
			auto: 'Automatic', classical: 'Allow classical', pq: 'Require PQ', hybrid: 'Require hybrid PQ',
		})) element.add(new Option(label, value));
		element.value = settings.policy[mode];
	}
	diagnostics.addEventListener('toggle', async () => {
		if (!diagnostics.open) return;
		copy.disabled = true;
		report.textContent = 'Checking…';
		try {
			report.textContent = JSON.stringify(await send({ type: 'providerDiagnostics' }), null, 2);
			copy.disabled = false;
		} catch (error) { report.textContent = 'Report unavailable.'; onError(error); }
	});
	copy.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(report.textContent || '');
			copy.textContent = 'Copied';
			setTimeout(() => { copy.textContent = 'Copy sanitized report'; }, 2000);
		} catch (error) { onError(error); }
	});
}

async function importKey(id: string) {
	if (importing) return;
	importing = true;
	toggleOnly();
	importStatus.hidden = false;
	importStatus.textContent = 'Choose a key in the system file picker, then check its fingerprint.';
	try {
		const result = await send<KeyImportResult>({ type: 'importRpgpKey', targetProvider: id });
		if (result.status === 'cancelled') {
			importStatus.textContent = 'Import cancelled. No key was saved.';
			return;
		}
		const kind = result.kind === 'secret' ? 'private key' : 'public certificate';
		importStatus.textContent = `Imported v${result.version} ${kind} · ${result.fingerprint}`;
		try {
			await refreshKeys();
			if (result.kind === 'secret') importStatus.textContent += ' · Review Your identity below.';
		} catch {
			importStatus.textContent += ' · Refresh applications to reload the key list.';
		}
	} catch (error) {
		importStatus.textContent = (error as { code?: string })?.code === 'OPERATION_TIMEOUT'
			? 'Key import timed out. Refresh applications before trying again.'
			: error instanceof Error ? error.message : 'Key import failed.';
	} finally {
		importing = false;
		toggleOnly();
	}
}

function importRow(p: ProviderReport['providers'][number]) {
	const row = document.createElement('div');
	row.className = 'key-import';
	const hint = document.createElement('span');
	const button = document.createElement('button');
	button.type = 'button';
	if (p.needsZenity) {
		hint.textContent = 'Install Zenity to confirm key imports on Linux, then refresh applications.';
		row.append(hint);
		return row;
	}
	if (p.operations.includes('importRpgpKey')) {
		hint.textContent = 'Choose a public certificate or a passphrase-protected private key. Onion Email saves a separate local copy.';
		button.dataset.import = p.id;
		button.textContent = 'Import key';
		button.addEventListener('click', () => { void importKey(p.id); });
	} else {
		hint.textContent = 'To import keys, run the updated setup script in Connection and restart the browser.';
		button.textContent = 'Open Connection';
		button.addEventListener('click', () => {
			const panel = document.querySelector<HTMLDetailsElement>('#connection')!;
			panel.open = true;
			panel.scrollIntoView({ block: 'center' });
			panel.querySelector('summary')?.focus();
		});
	}
	row.append(hint, button);
	return row;
}

export function readProviders(): ProviderSettings {
	return {
		preferred: preferred.value, only: only.checked, disabled: [...disabled],
		policy: {
			format: select('format').value as ProviderSettings['policy']['format'],
			encryption: select('encryption').value as ProviderSettings['policy']['encryption'],
			signatures: select('signatures').value as ProviderSettings['policy']['signatures'],
			hardware: checkbox('hardware').checked,
		},
	};
}

export async function scanProviders(refresh = false) {
	diagnostics.open = false;
	list.textContent = 'Looking for local applications…';
	try {
		const { providers, unavailable } = await send<ProviderReport>({ type: 'providers', refresh });
		applications = providers;
		const current = preferred.value;
		list.replaceChildren();
		preferred.replaceChildren(new Option('Automatic', 'auto'));
		for (const p of providers) {
			const duplicate = providers.some(other => other !== p && other.name === p.name && other.version === p.version);
			const shared = providers.some(other => other !== p && other.database === p.database);
			const folder = p.location.split(/[/\\]/).pop() || 'Default';
			const title = p.name + ' ' + p.version + (duplicate ? ' · ' + p.location : '');
			const option = new Option(title, p.id);
			option.disabled = disabled.has(p.id) || !p.available;
			preferred.add(option);
			const card = document.createElement('div');
			card.className = 'provider-card';
			const label = document.createElement('label');
			label.className = 'option-check';
			const check = document.createElement('input');
			check.type = 'checkbox';
			check.checked = !disabled.has(p.id);
			check.addEventListener('change', () => {
				if (check.checked) disabled.delete(p.id);
				else disabled.add(p.id);
				if (!check.checked && preferred.value === p.id) preferred.value = 'auto';
				option.disabled = !check.checked || !p.available;
				toggleOnly();
			});
			label.append(check, p.name + ' ' + p.version);
			const badge = document.createElement('small');
			badge.textContent = providerCount(p);
			label.append(badge);
			const detail = document.createElement('p');
			detail.textContent = [
				p.keyVersions.map(v => 'v' + v).join(', '),
				'PQ encryption ' + (p.pqEncryption ? 'yes' : 'no'),
				'PQ signatures ' + (p.pqSignatures ? 'yes' : 'no'),
				...(p.hardware ? ['Hardware key detected'] : []),
			].join(' · ');
			const paths = document.createElement('details');
			const summary = document.createElement('summary');
			summary.textContent = (shared ? 'Shared database · ' : 'Key database · ') + folder;
			const chevron = document.createElement('img');
			chevron.className = 'chevron';
			chevron.src = '/lucide/chevron-down.svg';
			chevron.alt = '';
			summary.append(chevron);
			paths.append(summary, [p.location, p.executable, p.database, p.error, p.algorithms.join(', '), p.operations.join(', ')].filter(Boolean).join('\n'));
			card.append(label, detail, paths);
			if (p.engine === 'rpgp' && p.available) card.append(importRow(p));
			list.append(card);
		}
		if (current !== 'auto' && !providers.some(p => p.id === current)) {
			preferred.add(new Option('Saved application unavailable', current));
		}
		preferred.value = current;
		toggleOnly();
		if (!providers.length) list.append('No supported application found. Install GnuPG or Sequoia, then refresh.');
		for (const issue of unavailable) {
			const error = document.createElement('p');
			error.textContent = issue.name === 'GpgFrontend / rPGP'
				? 'GpgFrontend uses a separate rPGP database. To use one of its keys here, export it from GpgFrontend and import the copy into Onion Email.'
				: issue.name + ' · ' + issue.reason;
			list.append(error);
		}
	} catch (error) {
		list.textContent = 'Update or install the native connector to choose applications.';
		throw error;
	}
}
