// 2FA lock helpers shared by the unlock prompt, the settings sheet and every surface that shows codes.
import { formatNumber, t } from './i18n.svelte.js';

// The relock choices, in seconds; 0 keeps codes unlocked until the vault locks.
export const UNLOCK_CHOICES = [
  { value: 30, key: 'totpLock.s30' },
  { value: 60, key: 'totpLock.m1' },
  { value: 300, key: 'totpLock.m5' },
  { value: 3600, key: 'totpLock.h1' },
  { value: 0, key: 'totpLock.untilVaultLocks' },
];
export const DEFAULT_UNLOCK_SECONDS = 300;
export const MIN_PASSWORD = 8;
// Sent on window after a successful 2FA unlock, so every surface showing codes fetches them again.
export const UNLOCKED_EVENT = 'lgk-totp-unlocked';

/** True when a failed call says the 2FA codes are locked. */
export function isTotpLocked(result) {
  return !!result && result.ok === false && result.error?.code === 'totp_locked';
}

/** The message for a failed 2FA password call: wrong password (or recovery code), a wait, or the API's own text. */
export function passwordError(result, recovery = false) {
  const error = result?.error ?? {};
  if (error.code === 'totp_password' || error.code === 'totp_wait') {
    const wait = Number(error.wait ?? error.seconds ?? 0);
    if (wait > 0) return t('totpLock.wait', { seconds: formatNumber(Math.ceil(wait)) });
    if (error.code === 'totp_wait') return error.message ?? '';
    return t(recovery ? 'totpLock.wrongRecoveryCode' : 'totpLock.wrongPassword');
  }
  if (error.code === 'totp_recovery_format') return t('totpLock.recoveryFormat');
  if (error.code === 'totp_share_owner') return t('totpLock.errShareOwner');
  if (error.code === 'totp_no_recovery') return t('totpLock.errNoRecovery');
  if (error.code === 'totp_share_multi') return t('totpLock.errShareMulti');
  return error.message ?? '';
}

/** Which lock a locked code belongs to: a shared collection's lock ({collectionId, collectionName}) or the
 *  personal one (collectionId null). Reads an item / code row (totp_lock_collection, totp_lock_collection_name)
 *  or a failed call's error (collection_id, collection_name); either may be absent (then: personal). */
export function lockTarget(source) {
  const from = source?.ok === false ? (source.error ?? {}) : (source ?? {});
  let id = from.totp_lock_collection ?? from.collection_id ?? null;
  let name = from.totp_lock_collection_name ?? from.collection_name ?? '';
  if (id && typeof id === 'object') { name = id.name ?? name; id = id.id ?? null; }
  return { collectionId: id || null, collectionName: name || '' };
}

/** A recovery code as its groups of five ("ABCDE-FGHJK-..." or plain 25 characters). */
export function recoveryGroups(code) {
  const clean = String(code ?? '').replace(/[\s-]/g, '');
  return clean.match(/.{1,5}/g) ?? [];
}

/** "4:05" for the time left before codes lock again. */
export function formatRemaining(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  if (s >= 3600) return `${Math.floor(s / 3600)}:${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
