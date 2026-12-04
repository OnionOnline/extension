import { defineConfig } from 'wxt';

export default defineConfig({
	webExt: {
		startUrls: ['chrome://extensions'],
		chromiumArgs: [
			'--user-data-dir=./.wxt/chrome-preview',
			'--disable-features=DisableLoadExtensionCommandLineSwitch',
		],
	},
	manifest: ({ browser }) => ({
		name: 'Onion Email',
		description: 'Encrypt and decrypt mail with your local OpenPGP client.',
		permissions: ['storage', 'nativeMessaging', 'alarms', 'clipboardRead', 'scripting', 'webNavigation'],
		host_permissions: ['https://*/*'],
		icons: {
			16: '/icon-16.png',
			32: '/icon-32.png',
			48: '/icon-48.png',
			128: '/icon-128.png',
		},
		...(browser === 'firefox' ? { browser_specific_settings: {
			gecko: {
				id: 'extension@onion.email',
				strict_min_version: '140.0',
				data_collection_permissions: { required: ['personallyIdentifyingInfo'] },
			},
			gecko_android: {
				strict_min_version: '142.0',
			},
		} } : {}),
	}),
});
