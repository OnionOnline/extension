export type NativeSystem = 'macos' | 'linux' | 'windows';
export type NativeBrowser = 'auto' | 'brave' | 'opera' | 'vivaldi' | 'chrome' | 'chromium' | 'edge' | 'firefox';

const platforms = { macos: 'darwin', linux: 'linux', windows: 'windows' } as const;

export function connectorHashes(json: string): Record<string, string> {
	const hashes = JSON.parse(json || '{}');
	for (const system of Object.values(platforms)) {
		for (const arch of ['x64', 'arm64']) {
			const hash = hashes?.[`${system}-${arch}`];
			if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash)) {
				throw new Error(`Missing or invalid connector checksum for ${system}-${arch}.`);
			}
		}
	}
	return hashes;
}

export function nativeSetupCommand(
	system: NativeSystem, browser: NativeBrowser, extensionId = '', releaseTag = '', checksums = '',
): string {
	if (!Object.hasOwn(platforms, system)) throw new Error('Unsupported system.');
	if (!['auto', 'chrome', 'chromium', 'brave', 'vivaldi', 'opera', 'edge', 'firefox'].includes(browser)) {
		throw new Error('Unsupported browser.');
	}
	const gecko = browser === 'firefox' || (browser === 'auto' && (!extensionId || extensionId === 'extension@onion.email'));
	if (!gecko && !/^[a-p]{32}$/.test(extensionId)) {
		throw new Error('A 32-character Chromium extension ID is required.');
	}
	const args = `--browser ${browser}${gecko ? '' : ` --extension-id ${extensionId}`}`;
	if (releaseTag && !/^v?\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(releaseTag)) throw new Error('Invalid release tag.');
	const platform = platforms[system];
	const hashes = releaseTag ? connectorHashes(checksums) : null;
	const url = `https://github.com/OnionOnline/extension/releases/download/${releaseTag}/onion-native-${platform}-`;
	const arm64 = hashes?.[platform + '-arm64'];
	const x64 = hashes?.[platform + '-x64'];

	if (system === 'windows') {
		const source = hashes ? `$archive = Join-Path $dir 'connector.tar.gz'
		Invoke-WebRequest -UseBasicParsing -Uri "${url}$arch.tar.gz" -OutFile $archive`
			: `$base = Join-Path $PWD "dist/onion-native-windows-$arch"
		$archive = "$base.tar.gz"
		$expected = (Get-Content -LiteralPath "$base.sha256" -TotalCount 1).Split(' ')[0]`;
		return `& {
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	$cpu = ([string]$env:PROCESSOR_ARCHITEW6432).Trim()
	if (!$cpu) { $cpu = ([string]$env:PROCESSOR_ARCHITECTURE).Trim() }
	if (!$cpu) { $cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() }
	switch -Regex ($cpu) {
		'^(ARM64|AARCH64)$' { $arch = 'arm64'${hashes ? `; $expected = '${arm64}'` : ''} }
		'^(AMD64|X64|X86_64)$' { $arch = 'x64'${hashes ? `; $expected = '${x64}'` : ''} }
		default { throw "Onion Email requires x64 or ARM64. Detected '$cpu'." }
	}
	$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
	New-Item -ItemType Directory -Path $dir | Out-Null
	try {
		${source}
		$sha = [Security.Cryptography.SHA256]::Create()
		try {
			$stream = [IO.File]::OpenRead($archive)
			try {
				$actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
			} finally { $stream.Dispose() }
		} finally { $sha.Dispose() }
		if ($actual -ne $expected) {
			throw 'Onion Email connector checksum mismatch.'
		}
		tar.exe -xzf $archive -C $dir
		if ($LASTEXITCODE -ne 0) { throw 'Could not extract the connector.' }
		& (Join-Path $dir 'host.exe') --register ${args}
		if ($LASTEXITCODE -ne 0) { throw "Registration failed ($LASTEXITCODE)." }
	} finally {
		Remove-Item -LiteralPath $dir -Recurse -Force
	}
}`;
	}

	const source = hashes ? `archive="$dir/connector.tar.gz"
	url="${url}$arch.tar.gz"
	if command -v curl >/dev/null; then
		curl -q -fsSL --proto '=https' "$url" -o "$archive"
	elif command -v wget >/dev/null; then
		wget --https-only -O "$archive" "$url"
	else
		echo 'This script needs curl or wget.' >&2
		exit 1
	fi`
		: `base="$PWD/dist/onion-native-${platform}-$arch"
	archive="$base.tar.gz"
	read -r expected rest < "$base.sha256"`;
	return `(
	set -e
	umask 077
	case "$(uname -m)" in
		arm64|aarch64) arch=arm64${hashes ? `; expected=${arm64}` : ''} ;;
		x86_64|amd64) arch=x64${hashes ? `; expected=${x64}` : ''} ;;
		*) echo 'Onion Email requires x64 or ARM64.' >&2; exit 1 ;;
	esac
	dir="$(mktemp -d)" || exit 1
	trap 'rm -rf "$dir"' EXIT
	${source}
	if command -v sha256sum >/dev/null; then
		sum="$(sha256sum < "$archive")"
	elif command -v shasum >/dev/null; then
		sum="$(shasum -a 256 < "$archive")"
	else
		echo 'This script needs sha256sum or shasum.' >&2
		exit 1
	fi
	[ "\${sum%% *}" = "$expected" ] || { echo 'Onion Email connector checksum mismatch.' >&2; exit 1; }
	tar -xzf "$archive" -C "$dir"
	"$dir/host" --register ${args}
)`;
}
