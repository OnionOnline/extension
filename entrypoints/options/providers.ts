import { send } from '../../lib/client';
import type { ProviderReport, ProviderSettings } from '../../lib/provider-settings';

const select = (name: string) => document.querySelector<HTMLSelectElement>('#' + name)!;
const checkbox = (name: string) => document.querySelector<HTMLInputElement>('#' + name)!;
const preferred = select('provider');
const only = checkbox('only-provider');
const list = document.querySelector<HTMLElement>('#provider-list')!;
const diagnostics = document.querySelector<HTMLDetailsElement>('#diagnostics')!;
const report = document.querySelector<HTMLElement>('#diagnostic-text')!;
const copy = document.querySelector<HTMLButtonElement>('#copy-diagnostics')!;
let disabled = new Set<string>();

function toggleOnly() {
	only.disabled = preferred.value === 'auto';
	if (only.disabled) only.checked = false;
}

export function initProviders(settings: ProviderSettings, onError: (error: unknown) => void) {
	disabled = new Set(settings.disabled);
	preferred.addEventListener('change', toggleOnly);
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
			badge.textContent = p.available ? p.keyCount + (p.keyCount === 1 ? ' key · ' : ' keys · ') + p.secretCount + ' private' : 'Unavailable · check key database';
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
			error.textContent = issue.name + ' · ' + issue.reason;
			list.append(error);
		}
	} catch (error) {
		list.textContent = 'Update or install the native connector to choose applications.';
		throw error;
	}
}
