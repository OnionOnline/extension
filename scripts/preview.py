#!/usr/bin/env python3
"""Create local visual previews using identifiers from the installed OpenPGP applications."""
from html import escape
from pathlib import Path
import json
import re
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'native'))
from connector import dispatch

build = root / '.output' / 'chrome-mv3'
out = root / 'preview'
out.mkdir(exist_ok=True)
ring = dispatch({'action':'keyring','protocolVersion':2})
version = json.loads((root / 'package.json').read_text())['version']
keys = ring['identities']
primary = next((key for key in keys if key['fingerprint'] == ring['defaultFingerprint']), None)
primary_label = primary['label'] if primary else 'No local key found'
options = [f'<option value="">Primary local key — {escape(primary_label)}</option>']
for key in keys:
	label = key['label'] or key['fingerprint']
	options.append(f'<option value="{escape(key["fingerprint"])}">{escape(label)} · {key["fingerprint"][-16:]}</option>')

for page in ('popup', 'options'):
	html = (build / f'{page}.html').read_text()
	if '<style>' not in html:
		raise SystemExit(f'CSS not found for {page}; run npm run build first')
	html = re.sub(r'<script type="module"[^>]+></script>', '', html)
	html = re.sub(r'<link rel="modulepreload"[^>]*>', '', html)
	html = html.replace('src="/icon-', 'src="../public/icon-')
	html = html.replace('href="/icon-', 'href="../public/icon-')
	html = html.replace('src="/lucide/', 'src="../public/lucide/')
	html = html.replace('<code id="extension-id"></code>', '<code id="extension-id">Shown in the installed extension</code>')
	html = html.replace('<span id="extension-version"></span>', f'<span id="extension-version">{escape(version)}</span>')
	html = re.sub(r'<select id="(?:identity(?:-select)?|toolkit-identity)"[^>]*>.*?</select>',
		lambda match: match.group(0).split('>')[0].replace(' disabled', '') + '>' + ''.join(options) + '</select>', html, flags=re.DOTALL)
	if page == 'popup':
		html = re.sub(r'<p id="identity-detail" class="detail">.*?</p>',
			f'<p id="identity-detail" class="detail">Using {escape(primary_label)} · {ring["defaultFingerprint"][-16:]}</p>', html)
		html = html.replace('href="/options.html"', 'href="options.html"')
		preview_navigation = '''<script>
const home = document.querySelector('#home-view');
const toolkit = document.querySelector('#toolkit-view');
const header = document.querySelector('main > header');
document.querySelector('#open-toolkit').addEventListener('click', () => {
	home.hidden = true; toolkit.hidden = false; header.hidden = true;
	document.querySelector('#toolkit-identity').value = document.querySelector('#identity-select').value;
});
document.querySelector('#back').addEventListener('click', () => {
	document.querySelector('#text').value = '';
	toolkit.hidden = true; home.hidden = false; header.hidden = false;
});
</script>'''
		toolkit = html.replace('<header>', '<header hidden>', 1)
		toolkit = toolkit.replace('<section id="home-view">', '<section id="home-view" hidden>', 1)
		toolkit = toolkit.replace('<section id="toolkit-view" hidden>', '<section id="toolkit-view">', 1)
		toolkit = toolkit.replace('<select id="toolkit-identity" disabled></select>', '<select id="toolkit-identity">' + ''.join(options) + '</select>')
		(out / 'toolkit.html').write_text(toolkit.replace('</body>', preview_navigation + '</body>'))
	else:
		html = html.replace('id="connection" class="notice"', 'id="connection" class="notice connected"')
		html = html.replace('src="../public/lucide/refresh-cw.svg" alt=""><span>Checking OpenPGP client…</span>',
			f'src="../public/lucide/circle-check.svg" alt=""><span>{escape(ring["gpgVersion"])} connected · {len(keys)} secret keys</span>')
		html = html.replace('<p id="client-command" class="detail"></p>',
			'<p id="client-command" class="detail">Check local applications using Refresh applications in the installed extension.</p>')
		html = html.replace('<p id="identity-detail" class="detail"></p>',
			f'<p id="identity-detail" class="detail">Fingerprint: {ring["defaultFingerprint"]}</p>')
		catalog = json.loads((root / 'lib/key-servers.json').read_text())
		servers = [s['url'] + (' (v6)' if s.get('v6') else '') for s in catalog]
		rows = ''.join(f'<div class="item"><div class="item-main">{escape(server)}</div><div class="item-actions"><button><img class="icon" src="../public/lucide/arrow-up.svg" alt=""></button><button><img class="icon" src="../public/lucide/arrow-down.svg" alt=""></button><button><img class="icon" src="../public/lucide/trash-2.svg" alt=""></button></div></div>' for server in servers)
		html = html.replace('<div id="servers" class="list"></div>', f'<div id="servers" class="list">{rows}</div>')
	html = html.replace('<p id="status" role="status"></p>', '<p id="status" role="status">Visual preview using local key labels. Buttons are inactive here.</p>')
	if page == 'popup':
		html = html.replace('</body>', preview_navigation + '</body>')
	(out / f'{page}.html').write_text(html)

print(f'Created {out / "popup.html"}, {out / "toolkit.html"}, and {out / "options.html"}')
