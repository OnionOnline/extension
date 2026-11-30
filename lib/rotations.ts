import { browser } from 'wxt/browser';
import type { RecipientKey } from './types';

export interface RotationAlert {
	email: string;
	currentFingerprint: string;
	candidate: RecipientKey;
	detectedAt: number;
}

export interface RotationState {
	alerts: Record<string, RotationAlert>;
	checkedAt: Record<string, number>;
	ignored: Record<string, string>;
	trackedFingerprint: Record<string, string>;
	usedKeys: Record<string, RecipientKey>;
}

const STORAGE_KEY = 'rotationState';

export async function getRotationState(): Promise<RotationState> {
	const stored = (await browser.storage.local.get(STORAGE_KEY))[STORAGE_KEY] as Partial<RotationState> | undefined;
	return { alerts: stored?.alerts ?? {}, checkedAt: stored?.checkedAt ?? {}, ignored: stored?.ignored ?? {}, trackedFingerprint: stored?.trackedFingerprint ?? {}, usedKeys: stored?.usedKeys ?? {} };
}

export async function saveRotationState(state: RotationState): Promise<void> {
	await browser.storage.local.set({ [STORAGE_KEY]: state });
}
