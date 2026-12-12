// The member's signed names for their devices (docs/PROTOCOL.md §5,
// `DeviceName`). An ally has no device list of the member's, so without one
// their feed could only say "A computer" until a daily report named it. The
// member's browser signs each device's name when it approves the device,
// and on the Computers page for any device whose stored name is missing,
// doesn't verify under the member's current key (the keys were replaced),
// or names something else.

import {
	deviceNameSigningBytes,
	signWith,
	validDeviceName,
	verifySigned,
	type DeviceName,
	type Signed
} from './crypto/proto.ts';
import type { DeviceSummary } from './types.ts';

/** Whose names are signed, and with which key. */
export interface Namer {
	instanceId: string;
	memberId: string;
	signSeed: Uint8Array;
	signPk: Uint8Array;
}

/**
 * Whether `d` needs its name signed (again): an approved device whose name
 * a reader may show, with no stored name that verifies under the member's
 * key for this instance, member, device and name.
 */
export function needsSignedName(d: DeviceSummary, n: Omit<Namer, 'signSeed'>): boolean {
	if (d.status !== 'active' || !validDeviceName(d.name)) return false;
	const s = d.signed_name;
	if (!s) return true;
	return !(
		s.instance_id === n.instanceId &&
		s.member_id === n.memberId &&
		s.device_id === d.device_id &&
		s.name === d.name &&
		verifySigned(n.signPk, s, deviceNameSigningBytes)
	);
}

/**
 * The signed name for `d`, dated now, or just after the stored one if this
 * clock is behind it (the instance keeps only a newer one).
 */
export function signName(
	d: Pick<DeviceSummary, 'device_id' | 'name' | 'signed_name'>,
	n: Namer,
	nowMs: number
): Signed<DeviceName> {
	const after = typeof d.signed_name?.named_at_ms === 'number' ? d.signed_name.named_at_ms + 1 : 0;
	return signWith(
		n.signSeed,
		{
			instance_id: n.instanceId,
			member_id: n.memberId,
			device_id: d.device_id,
			name: d.name,
			named_at_ms: Math.max(nowMs, after)
		},
		deviceNameSigningBytes
	);
}

/** The path the signed name is stored at. */
export function namePath(deviceId: string): string {
	return `/v1/me/devices/${encodeURIComponent(deviceId)}/name`;
}
