import type { RecipientKey } from './types';
import type { RotationState } from './rotations';

export function recordRotationCheck(state: RotationState, email: string, assigned: RecipientKey, candidate: RecipientKey | null, now: number): void {
	state.checkedAt[email] = now;
	if (!candidate) return;
	if (candidate.fingerprint === assigned.fingerprint || state.ignored[email] === candidate.fingerprint) {
		delete state.alerts[email];
		return;
	}
	const previous = state.alerts[email];
	state.alerts[email] = {
		email,
		currentFingerprint: assigned.fingerprint,
		candidate,
		detectedAt: previous?.candidate.fingerprint === candidate.fingerprint ? previous.detectedAt : now,
	};
}
