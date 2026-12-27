export type NativeSystem = 'macos' | 'linux' | 'windows';
export type NativeBrowser = 'auto' | 'brave' | 'opera' | 'vivaldi' | 'chrome' | 'chromium' | 'edge' | 'firefox';

const SOURCE = 'https://github.com/OnionOnline/extension/archive/refs/heads/main';

export function nativeSetupCommand(system: NativeSystem, browser: NativeBrowser, extensionId = '', releaseTag = ''): string {
	if (!['auto', 'chrome', 'chromium', 'brave', 'vivaldi', 'opera', 'edge', 'firefox'].includes(browser)) {
		throw new Error('Unsupported browser.');
	}
	const gecko = browser === 'firefox' || (browser === 'auto' && (!extensionId || extensionId === 'extension@onion.email'));
	if (!gecko && !/^[a-p]{32}$/.test(extensionId)) {
		throw new Error('A 32-character Chromium extension ID is required.');
	}
	const argumentsText = `--browser ${browser}${gecko ? '' : ` --extension-id ${extensionId}`}`;
	if (releaseTag) {
		if (!/^v?\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(releaseTag)) throw new Error('Invalid release tag.');
		const repo = 'OnionOnline/extension';
		const get = `gh release download ${releaseTag} --repo ${repo} --pattern install-release.py`;
		const verify = `--repo ${repo} --signer-workflow ${repo}/.github/workflows/native-release.yml --source-ref refs/tags/${releaseTag} --deny-self-hosted-runners`;
		if (system === 'windows') {
			return `& { $dir=Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null; try { ${get} --dir $dir; if ($LASTEXITCODE) { throw 'Download failed' }; $file=Join-Path $dir 'install-release.py'; gh attestation verify $file ${verify}; if ($LASTEXITCODE) { throw 'Verification failed' }; py -3 -I $file ${releaseTag} ${argumentsText}; if ($LASTEXITCODE) { throw 'Installation failed' } } finally { Remove-Item -LiteralPath $dir -Recurse -Force } }`;
		}
		return `( set -e; temp_dir="$(mktemp -d)" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; ${get} --dir "$temp_dir" && gh attestation verify "$temp_dir/install-release.py" ${verify} && python3 -I "$temp_dir/install-release.py" ${releaseTag} ${argumentsText} )`;
	}
	if (system === 'windows') {
		return `& { $tempDir=Join-Path ([System.IO.Path]::GetTempPath()) ('onion-email-' + [guid]::NewGuid().ToString('N')); try { New-Item -ItemType Directory -Path $tempDir -Force | Out-Null; $archive=Join-Path $tempDir 'source.zip'; Invoke-WebRequest -Uri '${SOURCE}.zip' -OutFile $archive -ErrorAction Stop; Expand-Archive -LiteralPath $archive -DestinationPath $tempDir -ErrorAction Stop; $setup=Join-Path $tempDir 'extension-main/scripts/setup-native.py'; if (-not (Test-Path -LiteralPath $setup)) { throw 'Onion Email setup file is missing from the downloaded archive.' }; py -3 $setup ${argumentsText}; if ($LASTEXITCODE -ne 0) { throw 'Could not install Onion Email native host.' } } finally { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue } }`;
	}
	return `( temp_dir="$(mktemp -d "\${TMPDIR:-/tmp}/onion-email.XXXXXX")" || exit 1; trap 'rm -rf "$temp_dir"' EXIT; curl --fail --location --silent --show-error '${SOURCE}.tar.gz' -o "$temp_dir/source.tar.gz" && mkdir "$temp_dir/source" && tar -xzf "$temp_dir/source.tar.gz" -C "$temp_dir/source" --strip-components=1 && python3 "$temp_dir/source/scripts/setup-native.py" ${argumentsText} )`;
}
