import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import TotpLockSheet from './TotpLockSheet.svelte';
import DetailPane from './DetailPane.svelte';
import CollectionShare from './CollectionShare.svelte';
import { ALPHA, fakeApi } from '../test/fakeApi.js';
import { t } from '../lib/i18n.svelte.js';
import { lockTarget, passwordError, recoveryGroups } from '../lib/totpLock.js';

afterEach(() => { vi.restoreAllMocks(); delete window.pywebview; });

const CODE = 'K7QMR-W2XPA-9HDZT-B4NCE-6YGFU';
const OFF = { ok: true, enabled: false, unlocked: false, unlock_seconds: 300, remaining: null, mixed: false, recovery: false, shared_plain: 0 };
const ON = { ...OFF, enabled: true, unlocked: true, remaining: 200, recovery: true };
const LOCKED = { ...ON, unlocked: false, remaining: null };

async function type(label, value) {
  await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

describe('recovery code', () => {
  it('turning on shows the recovery code once; Close waits for "I saved my recovery code"', async () => {
    const api = fakeApi({
      totp_lock_status: vi.fn().mockResolvedValueOnce(OFF).mockResolvedValue(ON),
      totp_lock_enable: vi.fn().mockResolvedValue({ ok: true, recovery_code: CODE }),
    });
    const onclose = vi.fn();
    render(TotpLockSheet, { onclose });
    await screen.findByText(t('totpLock.enableIntro'));
    await type(t('totpLock.password'), 'two-factor-pw');
    await type(t('totpLock.passwordAgain'), 'two-factor-pw');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    await waitFor(() => expect(api.totp_lock_enable).toHaveBeenCalledWith('two-factor-pw', 300));
    const shown = await screen.findByLabelText(t('totpLock.recoveryCode'));
    expect([...shown.querySelectorAll('.chunk')].map((c) => c.textContent)).toEqual(CODE.split('-'));
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.recoveryCopy') }));
    await waitFor(() => expect(api.totp_lock_copy_recovery).toHaveBeenCalledWith(CODE)); // the app copies and clears it
    const close = screen.getByRole('button', { name: t('common.close') });
    expect(close).toBeDisabled();
    await fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    expect(onclose).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByLabelText(t('totpLock.recoverySaved')));
    await fireEvent.click(close);
    expect(await screen.findByRole('button', { name: t('totpLock.lockNow') })).toBeInTheDocument();
    expect(screen.queryByText('K7QMR')).not.toBeInTheDocument();
  });

  it('Forgot leads to the recovery form: code + new password twice; remove keys is the last resort', async () => {
    const api = fakeApi({
      totp_lock_status: vi.fn().mockResolvedValue(LOCKED),
      totp_lock_recover: vi.fn()
        .mockResolvedValueOnce({ ok: false, error: { code: 'totp_recovery_format', message: 'x' } })
        .mockResolvedValue({ ok: true }),
    });
    render(TotpLockSheet, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.forgotTitle') }));
    await fireEvent.input(screen.getByLabelText(t('totpLock.recoveryCode')), { target: { value: 'nope' } });
    await type(t('totpLock.newPassword'), 'brand-new-pw');
    await type(t('totpLock.passwordAgain'), 'brand-new-pw');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.useRecovery') }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.recoveryFormat'));
    expect(screen.getByLabelText(t('totpLock.recoveryCode')).value).toBe('');
    await fireEvent.input(screen.getByLabelText(t('totpLock.recoveryCode')), { target: { value: CODE } });
    await type(t('totpLock.newPassword'), 'brand-new-pw');
    await type(t('totpLock.passwordAgain'), 'brand-new-pw');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.useRecovery') }));
    await waitFor(() => expect(api.totp_lock_recover).toHaveBeenLastCalledWith(CODE, 'brand-new-pw'));
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.forgotTitle') }));
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.forgotLastResort') }));
    expect(screen.getByRole('button', { name: t('totpLock.forgotBtn') })).toBeDisabled();
  });

  it('a lock without a recovery code says so and offers to create one', async () => {
    const api = fakeApi({ totp_lock_status: vi.fn().mockResolvedValue({ ...ON, recovery: false }) });
    render(TotpLockSheet, { onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.noRecoveryWarn'))).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.createRecovery') }));
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.createRecovery') }));
    await waitFor(() => expect(api.totp_lock_new_recovery_code).toHaveBeenCalled());
    expect(await screen.findByLabelText(t('totpLock.recoverySaved'))).toBeInTheDocument();
  });

  it('New recovery code asks first, then shows the code', async () => {
    const api = fakeApi({ totp_lock_status: vi.fn().mockResolvedValue(ON) });
    render(TotpLockSheet, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.newRecovery') }));
    expect(screen.getByText(t('totpLock.newRecoveryBody'))).toBeInTheDocument();
    expect(api.totp_lock_new_recovery_code).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.newRecovery') }));
    expect(await screen.findByLabelText(t('totpLock.recoveryCode'))).toBeInTheDocument();
  });

  it('shows the shared-collections count only when above 0', async () => {
    fakeApi({ totp_lock_status: vi.fn().mockResolvedValue({ ...ON, shared_plain: 3 }) });
    const { unmount } = render(TotpLockSheet, { onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.sharedPlainNew', { count: 3 }))).toBeInTheDocument();
    unmount();
    fakeApi({ totp_lock_status: vi.fn().mockResolvedValue(ON) });
    render(TotpLockSheet, { onclose: vi.fn() });
    await screen.findByRole('button', { name: t('totpLock.lockNow') });
    expect(screen.queryByText(t('totpLock.sharedPlainNew', { count: 0 }))).not.toBeInTheDocument();
  });

  it('maps the new error codes', () => {
    expect(passwordError({ ok: false, error: { code: 'totp_recovery_format' } })).toBe(t('totpLock.recoveryFormat'));
    expect(passwordError({ ok: false, error: { code: 'totp_password' } }, true)).toBe(t('totpLock.wrongRecoveryCode'));
    expect(passwordError({ ok: false, error: { code: 'totp_password' } })).toBe(t('totpLock.wrongPassword'));
    expect(passwordError({ ok: false, error: { code: 'totp_share_owner' } })).toBe(t('totpLock.errShareOwner'));
    expect(passwordError({ ok: false, error: { code: 'totp_no_recovery' } })).toBe(t('totpLock.errNoRecovery'));
    expect(passwordError({ ok: false, error: { code: 'totp_share_multi', message: 'x' } })).toBe(t('totpLock.errShareMulti'));
    expect(recoveryGroups('k7qmrw2xpa9hdztb4nce6ygfu'.toUpperCase())).toEqual(CODE.split('-'));
    expect(lockTarget({ totp_lock_collection: 'c1', totp_lock_collection_name: 'Family' })).toEqual({ collectionId: 'c1', collectionName: 'Family' });
    expect(lockTarget({ ok: false, error: { code: 'totp_locked', collection_id: 'c2', collection_name: 'Team' } })).toEqual({ collectionId: 'c2', collectionName: 'Team' });
    expect(lockTarget({ totp_locked: true })).toEqual({ collectionId: null, collectionName: '' });
  });
});

describe('shared collection 2FA lock', () => {
  const SHARE = { ok: true, enabled: true, unlocked: true, remaining: 100, owner: true, plain: 0, recovery: true };

  it('owner turns it on with the warnings, gets the recovery code', async () => {
    const api = fakeApi({
      totp_share_lock_status: vi.fn().mockResolvedValueOnce({ ...SHARE, enabled: false, unlocked: false, plain: 4 }).mockResolvedValue(SHARE),
      totp_share_lock_enable: vi.fn().mockResolvedValue({ ok: true, recovery_code: CODE }),
    });
    render(TotpLockSheet, { collectionId: 'c1', collectionName: 'Family', onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.shareUpdateFirst'))).toBeInTheDocument();
    expect(screen.getByText(t('totpLock.shareReuseWarn'))).toBeInTheDocument();
    expect(screen.queryByLabelText(t('totpLock.unlockFor'))).not.toBeInTheDocument();
    await type(t('totpLock.password'), 'family-codes');
    await type(t('totpLock.passwordAgain'), 'family-codes');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    await waitFor(() => expect(api.totp_share_lock_enable).toHaveBeenCalledWith('c1', 'family-codes'));
    expect(await screen.findByLabelText(t('totpLock.recoverySaved'))).toBeInTheDocument();
  });

  it('owner sees the plain count and locks the rest', async () => {
    const api = fakeApi({
      totp_share_lock_status: vi.fn().mockResolvedValueOnce({ ...SHARE, plain: 2 }).mockResolvedValue(SHARE),
      totp_share_lock_enable: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(TotpLockSheet, { collectionId: 'c1', collectionName: 'Family', onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.sharePlain', { count: 2 }), { exact: false })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.shareLockRest') }));
    await waitFor(() => expect(api.totp_share_lock_enable).toHaveBeenCalledWith('c1', null));
  });

  it('a member sees the locked state and unlocks with the collection prompt', async () => {
    const api = fakeApi({
      collection_share_members: vi.fn().mockResolvedValue({ ok: true, collection: { id: 'c1', name: 'Family' }, shared: true, is_owner: false,
        mode_text: 'Members can only view', mode_hint: '', folder: '', members: [], pending: [], removed: [], status: null, help: '', owner_loss: '' }),
      totp_share_lock_status: vi.fn().mockResolvedValue({ ...SHARE, owner: false, unlocked: false }),
      totp_share_lock_unlock: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(CollectionShare, { collectionId: 'c1', onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.shareLockedHere'))).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: t('totpLock.shareRow') })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.unlockBtn') }));
    const prompt = screen.getByRole('dialog', { name: t('totpLock.shareUnlockTitle', { name: 'Family' }) });
    expect(within(prompt).getByText(t('totpLock.shareUnlockHint'))).toBeInTheDocument();
    await type(t('totpLock.password'), 'family-codes');
    await fireEvent.click(within(prompt).getByRole('button', { name: t('totpLock.unlockBtn') }));
    await waitFor(() => expect(api.totp_share_lock_unlock).toHaveBeenCalledWith('c1', 'family-codes'));
  });

  it('the owner gets the share row that opens the sheet for that collection', async () => {
    const api = fakeApi({
      collection_share_members: vi.fn().mockResolvedValue({ ok: true, collection: { id: 'c1', name: 'Family' }, shared: true, is_owner: true,
        mode_text: 'Members can only view', mode_hint: '', folder: '', members: [], pending: [], removed: [], status: null, help: '', owner_loss: '' }),
      totp_share_lock_status: vi.fn().mockResolvedValue({ ...SHARE, enabled: false, unlocked: false }),
    });
    render(CollectionShare, { collectionId: 'c1', onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.shareRow') }));
    expect(await screen.findByText(t('totpLock.shareUpdateFirst'))).toBeInTheDocument();
    expect(api.totp_share_lock_status).toHaveBeenCalledWith('c1');
  });

  it('a locked code of an item in a locked share opens that collection\'s prompt', async () => {
    const api = fakeApi({
      item_detail: vi.fn().mockResolvedValue({ ok: true, kind: 'web', title: 'Alpha', subtitle: '', username: 'ann', has_password: true,
        has_totp: true, totp_locked: true, totp_lock_collection: 'c1', totp_lock_collection_name: 'Family', strict: false, notes: '',
        tags: [], target: '', origin: null, favorite: false, actions: [] }),
      totp_share_lock_unlock: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(DetailPane, { selected: ALPHA.ref });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.unlockBtn') }));
    expect(screen.getByRole('dialog', { name: t('totpLock.shareUnlockTitle', { name: 'Family' }) })).toBeInTheDocument();
    await type(t('totpLock.password'), 'family-codes');
    await fireEvent.click(screen.getAllByRole('button', { name: t('totpLock.unlockBtn') }).at(-1));
    await waitFor(() => expect(api.totp_share_lock_unlock).toHaveBeenCalledWith('c1', 'family-codes'));
    expect(api.totp_lock_unlock).not.toHaveBeenCalled();
  });

  it('turning a share lock on refused for two shared collections shows that message', async () => {
    fakeApi({
      totp_share_lock_status: vi.fn().mockResolvedValue({ ok: true, enabled: false, unlocked: false, owner: true, plain: 1, recovery: false }),
      totp_share_lock_enable: vi.fn().mockResolvedValue({ ok: false, error: { code: 'totp_share_multi', message: 'x' } }),
    });
    render(TotpLockSheet, { collectionId: 'c1', collectionName: 'Family', onclose: vi.fn() });
    await screen.findByText(t('totpLock.shareUpdateFirst'));
    await type(t('totpLock.password'), 'family-codes');
    await type(t('totpLock.passwordAgain'), 'family-codes');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.errShareMulti'));
  });

  it('a member leaving with locked codes is warned first, can unlock, and the count refreshes', async () => {
    const MEMBER = { ok: true, collection: { id: 'c1', name: 'Family' }, shared: true, is_owner: false, mode_text: 'Members can only view',
      mode_hint: '', folder: '', members: [], pending: [], removed: [], status: null, help: '', owner_loss: '' };
    const api = fakeApi({
      collection_share_members: vi.fn().mockResolvedValue(MEMBER),
      collection_share_leave: vi.fn().mockResolvedValue({ ...MEMBER, shared: false, linked: null, intro: '', pro: true }),
      totp_share_lock_status: vi.fn().mockResolvedValueOnce({ ...SHARE, owner: false, unlocked: false, leave_locked: 2 })
        .mockResolvedValue({ ...SHARE, owner: false, unlocked: true, leave_locked: 0 }),
      totp_share_lock_unlock: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(CollectionShare, { collectionId: 'c1', onclose: vi.fn() });
    await screen.findByText(t('totpLock.shareLockedHere'));
    await fireEvent.click(screen.getByRole('button', { name: t('collectionShare.leave') }));
    expect(api.collection_share_leave).not.toHaveBeenCalled();
    expect(screen.getByText(t('totpLock.leaveLocked', { count: 2 }))).toBeInTheDocument();
    const panel = screen.getByText(t('totpLock.leaveLocked', { count: 2 })).closest('.panel');
    await fireEvent.click(within(panel).getByRole('button', { name: t('totpLock.unlockBtn') }));
    await type(t('totpLock.password'), 'family-codes');
    const prompt = screen.getByRole('dialog', { name: t('totpLock.shareUnlockTitle', { name: 'Family' }) });
    await fireEvent.click(within(prompt).getByRole('button', { name: t('totpLock.unlockBtn') }));
    await waitFor(() => expect(screen.queryByText(t('totpLock.leaveLocked', { count: 2 }))).not.toBeInTheDocument());
    await fireEvent.click(within(panel).getByRole('button', { name: t('collectionShare.leave') }));
    await waitFor(() => expect(api.collection_share_leave).toHaveBeenCalledWith('c1'));
  });
});
