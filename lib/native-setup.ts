export type NativeSystem = 'macos' | 'linux' | 'windows';
export type NativeBrowser = 'chrome' | 'chromium' | 'edge' | 'firefox';

const SOURCE = 'https://github.com/OnionOnline/extension/archive/refs/heads/main';

export function nativeSetupCommand(system: NativeSystem, browser: NativeBrowser, extensionId = ''): string {
	if (browser !== 'firefox' && !/^[a-z0-9]{32}$/.test(extensionId)) {
		throw new Error('A 32-character Chromium extension ID is required.');
	}
	const argumentsText = `--browser ${browser}${browser === 'firefox' ? '' : ` --extension-id ${extensionId}`}`;
	if (system === 'windows') {
		return `& { $tempDir=Join-Path ([System.IO.Path]::GetTempPath()) ('onion-email-' + [guid]::NewGuid().ToString('N')); try { New-Item -ItemType Directory -Path $tempDir -Force | Out-Null; $archive=Join-Path $tempDir 'source.zip'; Invoke-WebRequest -Uri '${SOURCE}.zip' -OutFile $archive -ErrorAction Stop; Expand-Archive -LiteralPath $archive -DestinationPath $tempDir -ErrorAction Stop; $setup=Join-Path $tempDir 'extension-main/scripts/setup-native.py'; if (-not (Test-Path -LiteralPath $setup)) { throw 'Onion Email setup file is missing from the downloaded archive.' }; py -3 $setup ${argumentsText}; if ($LASTEXITCODE -ne 0) { throw 'Could not install Onion Email native host.' } } finally { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue } }`;
	}
	return `( temp_dir="$(mktemp -d "\${TMPDIR:-/tmp}/onion-email.XXXXXX")" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; curl --fail --location --silent --show-error '${SOURCE}.tar.gz' -o "$temp_dir/source.tar.gz" && mkdir "$temp_dir/source" && tar -xzf "$temp_dir/source.tar.gz" -C "$temp_dir/source" --strip-components=1 && python3 "$temp_dir/source/scripts/setup-native.py" ${argumentsText} )`;
}
