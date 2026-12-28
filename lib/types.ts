import type { ProviderSettings } from './provider-settings';

export interface Identity {
	version?: number;
	pqEncryption?: boolean;
	pqSignatures?: boolean;
	algorithm?: string;
	providers?: string[];
	revoked?: boolean;
	invalid?: boolean;
	fingerprint: string;
	label: string;
	emails: string[];
}

export interface Keyring {
	identities: Identity[];
	defaultFingerprint: string;
	gpgVersion: string;
	gpgPath: string;
}

export interface RecipientKey extends Identity {
	armor: string;
	server: string;
}

export interface KeyReferenceValidation {
	matched: boolean;
	fingerprint?: string;
	keyCount: number;
}

export type KeySource = 'local' | 'key-parameter' | 'attachment' | 'key-servers' | 'message-body';

export interface KeyDiscoveryContext {
	keyReference?: string;
	attachmentKeys?: string[];
	bodyKeyUrls?: string[];
}

export interface RecipientKeyOverride {
	fingerprint?: string;
	keyReference?: string;
	keyData?: string;
}

export interface Preferences {
	providers: ProviderSettings;
	keyServers: string[];
	keyDetectionOrder: KeySource[];
	defaultIdentity: string;
	autoDecrypt: boolean;
	attachPublicKey: boolean;
	showEncryptOnlyForOnion: boolean;
}

export interface PageContext {
	recipients: string[];
	body: string;
	selection: string;
	keyReference: string;
	sendMenuAvailable: boolean;
}

export type Request =
	| { type: 'providers'; refresh?: boolean }
	| { type: 'importRpgpKey'; targetProvider: string }
	| { type: 'providerDiagnostics' }
	| { type: 'keyring' }
	| { type: 'contentKeyring' }
	| { type: 'localPublicKeys' }
	| { type: 'inspect'; armor: string }
	| { type: 'lookupCandidate'; email: string; discovery?: KeyDiscoveryContext }
	| { type: 'validateKeyReference'; email: string; reference: string }
	| { type: 'openSiteKey'; url: string }
	| { type: 'siteKey'; id: string }
	| { type: 'registerComposeKey'; url: string; recipients: string[] }
	| { type: 'claimRoundcubeComposeKey' }
	| { type: 'claimProviderComposeKey'; recipients: string[] }
	| { type: 'icloudEditor'; action: 'read' | 'write' | 'read-selection' | 'write-selection'; text?: string; expected?: string }
	| { type: 'icloudPageContext' }
	| { type: 'composeKeys'; recipients: string[] }
	| { type: 'rotationAlerts' }
	| { type: 'checkRotations' }
	| { type: 'resolveRotation'; email: string; action: 'use-new' | 'keep-current' }
	| { type: 'encrypt'; text: string; recipients: string[]; identity?: string; keyReference?: string; keyData?: string; recipientKeyOverrides?: Record<string, RecipientKeyOverride>; discovery?: KeyDiscoveryContext; sign?: boolean; sender?: string; signingFallback?: boolean; passphrase?: string }
	| { type: 'decrypt'; text: string; passphrase?: string }
	| { type: 'sign'; text: string; identity: string; sender: string; passphrase?: string }
	| { type: 'openSigner'; id: string; identity: string; sender: string; fallback?: boolean; mode?: 'sign' | 'encrypt-sign' }
	| { type: 'signerSession'; id: string }
	| { type: 'signWithPassphrase'; id: string; identity: string; passphrase: string }
	| { type: 'contentPreferences' }
	| { type: 'exportPublic'; identity?: string }
	| { type: 'openViewer'; id: string; text: string }
	| { type: 'viewerText'; id: string }
	| { type: 'completeViewer'; id: string; plaintext: string }
	| { type: 'preferences' }
	| { type: 'savePreferences'; preferences: Preferences }
	| { type: 'pageAction'; action: 'encrypt' | 'decrypt' | 'encrypt-selection' | 'decrypt-selection'; sign?: boolean };

export type Response = { ok: true; data: unknown } | { ok: false; error: string; code?: string };
