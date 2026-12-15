<script>
  /** The 2FA lock sheet. Personal (Settings › Locking) or, with collectionId, one shared collection's lock
   *  (its owner turns it on, off, changes it and keeps its recovery code; members only unlock and lock).
   *  Turning on shows the recovery code once; "Forgot the 2FA password?" uses it to set a new password,
   *  with removing the locked keys as the last resort (personal only). Every password and code field is
   *  cleared from the page once its call is sent. */
  import { dialog } from '../lib/dialog.js';
  import { t } from '../lib/i18n.svelte.js';
  import { call } from '../lib/api.js';
  import { toast } from '../lib/toast.js';
  import { DEFAULT_UNLOCK_SECONDS, MIN_PASSWORD, UNLOCK_CHOICES, formatRemaining, passwordError, recoveryGroups } from '../lib/totpLock.js';
  import Button from './Button.svelte';
  import Field from './Field.svelte';
  import TotpUnlockPrompt from './TotpUnlockPrompt.svelte';

  // initial: { mode, code } to open on a step (the screenshot preview), e.g. { mode: 'recovery', code }.
  let { onclose, collectionId = null, collectionName = '', initial = null } = $props();
  let started = false;
  const shared = $derived(!!collectionId);
  let status = $state(null);
  // status | enable | change | disable | recover | wipe | recovery (code shown once) | newRecovery (confirm)
  let mode = $state('status');
  let old = $state('');
  let first = $state('');
  let second = $state('');
  let word = $state('');
  let code = $state(''); // a typed recovery code
  let shown = $state(''); // the recovery code being shown once
  let saved = $state(false);
  let seconds = $state(DEFAULT_UNLOCK_SECONDS);
  let error = $state('');
  let busy = $state(false);
  let unlocking = $state(false);
  let afterUnlock = null;
  let loadError = $state('');
  let now = $state(Date.now());
  let fetchedAt = 0;

  // The same actions for both locks: totp_lock_<name>(...) or totp_share_lock_<name>(collection_id, ...).
  function api(name, ...args) {
    return shared ? call(`totp_share_lock_${name}`, collectionId, ...args) : call(`totp_lock_${name}`, ...args);
  }

  function wipe() { old = ''; first = ''; second = ''; word = ''; code = ''; }
  $effect(() => () => { wipe(); shown = ''; });

  async function load() {
    const result = await api('status');
    if (!result.ok) { loadError = result.error?.message ?? ''; return; }
    loadError = '';
    status = result;
    fetchedAt = Date.now();
    now = fetchedAt;
    if (!started) {
      started = true;
      if (initial?.mode) { mode = initial.mode; shown = initial.code ?? ''; saved = false; return; }
    }
    if (mode === 'recovery') return; // the code stays until the user ticks "I saved it"
    if (!result.enabled) mode = canManage(result) ? 'enable' : 'status';
    else if (['enable', 'disable', 'wipe', 'recover'].includes(mode)) mode = 'status';
    if (UNLOCK_CHOICES.some((c) => c.value === result.unlock_seconds)) seconds = result.unlock_seconds;
  }

  // A member of a shared collection only unlocks and locks; the personal lock is always the user's own.
  function canManage(s) { return !shared || s?.owner !== false; }
  const owner = $derived(canManage(status));

  function left() { return Math.max(0, (status?.remaining ?? 0) - Math.floor((now - fetchedAt) / 1000)); }

  $effect(() => {
    load();
    const tick = setInterval(() => {
      now = Date.now();
      if (status?.unlocked && typeof status.remaining === 'number' && left() <= 0) load();
    }, 1000);
    return () => clearInterval(tick);
  });

  const TITLES = $derived({
    status: shared ? (owner ? t('totpLock.shareRow') : (collectionName || t('totpLock.shareLockedHere'))) : t('totpLock.title'), enable: shared ? t('totpLock.shareRow') : t('totpLock.enableTitle'),
    change: t('totpLock.changeTitle'), disable: t('totpLock.disableTitle'), recover: t('totpLock.useRecovery'),
    wipe: t('totpLock.forgotTitle'), recovery: t('totpLock.recoveryTitle'), newRecovery: t('totpLock.newRecovery'),
  });
  const title = $derived(TITLES[mode] ?? TITLES.status);
  const stateText = $derived.by(() => {
    if (!status?.enabled) return t('totpLock.off');
    if (shared && !status.unlocked) return owner ? t('totpLock.shareOn') : t('totpLock.shareLockedHere');
    if (!status.unlocked) return t('totpLock.locked');
    if (typeof status.remaining !== 'number') return t('totpLock.untilVaultLocks');
    return t('totpLock.unlockedFor', { time: formatRemaining(left()) });
  });
  const confirmWord = $derived(t('totpLock.forgotConfirmWord'));
  const wordMatches = $derived(!!word.trim() && word.trim().toLocaleLowerCase() === confirmWord.trim().toLocaleLowerCase());
  const groups = $derived(recoveryGroups(shown));

  function go(next) { wipe(); error = ''; mode = next; }

  // Client checks for a new 2FA password; the app checks again (and that it differs from the master password).
  function checkNew() {
    if (first.length < MIN_PASSWORD) return t('totpLock.tooShort');
    if (first !== second) return t('totpLock.mismatch');
    return '';
  }

  async function run(pending, done) {
    busy = true; error = '';
    wipe(); // the passwords and codes leave the page once the call is sent
    const result = await pending;
    busy = false;
    if (!result.ok) { if (result.error?.code !== 'cancelled') error = passwordError(result, mode === 'recover'); return null; }
    if (result.message) toast(result.message);
    await done(result);
    return result;
  }

  // A result that carries a recovery code shows it once; otherwise back to the status.
  async function showCodeOr(result) {
    if (result?.recovery_code) { shown = result.recovery_code; saved = false; mode = 'recovery'; await load(); return; }
    mode = 'status';
    await load();
  }

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    if (mode === 'enable' || mode === 'change' || mode === 'recover') {
      const problem = checkNew();
      if (problem) { error = problem; return; }
    }
    if (mode === 'recover' && !code.trim()) return;
    const back = async () => { mode = 'status'; await load(); };
    if (mode === 'enable') await run(shared ? api('enable', first) : api('enable', first, seconds), showCodeOr);
    else if (mode === 'change') await run(api('change', old, first), back);
    else if (mode === 'disable' && old) await run(api('disable', old), back);
    else if (mode === 'recover') {
      await run(api('recover', code, first), async () => { toast(t('totpLock.recovered')); window.dispatchEvent(new CustomEvent('lgk-totp-unlocked')); await back(); });
    } else if (mode === 'wipe' && wordMatches && !shared) await run(call('totp_lock_forget'), back);
    else if (mode === 'newRecovery') await run(api('new_recovery_code'), showCodeOr);
    else if (mode === 'recovery' && saved) { shown = ''; mode = 'status'; await load(); }
  }

  // New / create recovery code and "lock the rest" need the key unlocked: unlock first, then go on.
  function needUnlocked(next) {
    if (status?.unlocked) { next(); return; }
    afterUnlock = next;
    unlocking = true;
  }

  async function lockRest() {
    await run(api('enable', null), showCodeOr);
  }

  async function lockNow() {
    error = '';
    const result = await api('lock');
    if (!result.ok) { error = result.error?.message ?? ''; return; }
    await load();
  }

  async function setSeconds(event) {
    const value = Number(event.currentTarget.value);
    seconds = value;
    if (!status?.enabled) return;
    error = '';
    const result = await call('totp_lock_set_unlock_seconds', value);
    if (!result.ok) { error = result.error?.message ?? ''; return; }
    await load();
  }

  async function unlocked(ok) {
    unlocking = false;
    const next = afterUnlock;
    afterUnlock = null;
    if (ok) { await load(); next?.(); }
  }

  async function copyCode() {
    // The app copies it like a password: its clipboard clears after the same timeout (Settings).
    const result = await call('totp_lock_copy_recovery', shown);
    if (result.ok) { if (result.message) toast(result.message); return; }
    error = result.error?.message ?? '';
  }

  function cancel() {
    if (mode === 'recovery') { if (saved) { shown = ''; mode = 'status'; load(); } return; }
    if (mode === 'status' || !status?.enabled) onclose(!!status?.enabled);
    else go('status');
  }
</script>

<div class="scrim" role="dialog" aria-modal="true" use:dialog={{ onescape: cancel }} aria-label={title}>
  <form class="sheet glass" onsubmit={submit}>
    <h2>{title}</h2>
    {#if shared && collectionName && mode !== 'recovery' && (owner || mode !== 'status')}<p class="note">{collectionName}</p>{/if}
    {#if loadError}
      <p class="error" role="alert">{loadError}</p>
    {:else if !status}
      <p class="note" aria-busy="true">…</p>
    {:else if mode === 'recovery'}
      <p class="note warn">{t('totpLock.recoveryBody')}</p>
      <p class="code" aria-label={t('totpLock.recoveryCode')}>
        {#each groups as group, i (i)}<span class="chunk">{group}</span>{/each}
      </p>
      <div class="row"><Button label={t('totpLock.recoveryCopy')} onclick={copyCode} /></div>
      <label class="check"><input type="checkbox" bind:checked={saved} /> {t('totpLock.recoverySaved')}</label>
    {:else if mode === 'enable'}
      {#if shared}
        <p class="note">{t('totpLock.shareBody')}</p>
        <p class="note warn">{t('totpLock.shareUpdateFirst')}</p>
        <p class="note warn">{t('totpLock.shareReuseWarn')}</p>
      {:else}
        <p class="note">{t('totpLock.desc')}</p>
        <p class="note warn">{t('totpLock.enableIntro')}</p>
      {/if}
      <div class="group">
        <Field label={t('totpLock.password')} type="password" bind:value={first} autofocus autocomplete="new-password" />
        <Field label={t('totpLock.passwordAgain')} type="password" bind:value={second} autocomplete="new-password" />
      </div>
    {:else if mode === 'change'}
      <div class="group">
        <Field label={t('totpLock.oldPassword')} type="password" bind:value={old} autofocus autocomplete="current-password" />
        <Field label={t('totpLock.newPassword')} type="password" bind:value={first} autocomplete="new-password" />
        <Field label={t('totpLock.passwordAgain')} type="password" bind:value={second} autocomplete="new-password" />
      </div>
    {:else if mode === 'disable'}
      <div class="group">
        <Field label={t('totpLock.password')} type="password" bind:value={old} autofocus autocomplete="current-password" />
      </div>
    {:else if mode === 'recover'}
      {#if status.recovery === false}
        <p class="note warn">{t('totpLock.noRecovery')}</p>
      {:else}
        <label class="word">{t('totpLock.recoveryCode')}
          <input bind:value={code} autocomplete="off" spellcheck="false" placeholder={t('totpLock.recoveryHint')} /></label>
        <p class="note">{t('totpLock.recoverNewPassword')}</p>
        <div class="group">
          <Field label={t('totpLock.newPassword')} type="password" bind:value={first} autocomplete="new-password" />
          <Field label={t('totpLock.passwordAgain')} type="password" bind:value={second} autocomplete="new-password" />
        </div>
      {/if}
      {#if !shared}
        <button type="button" class="linkish" onclick={() => go('wipe')}>{t('totpLock.forgotLastResort')}</button>
      {/if}
    {:else if mode === 'wipe'}
      <p class="note warn">{t('totpLock.forgotText')}</p>
      <label class="word">{t('totpLock.forgotConfirmWord')}
        <input bind:value={word} autocomplete="off" spellcheck="false" /></label>
    {:else if mode === 'newRecovery'}
      <p class="note warn">{t('totpLock.newRecoveryBody')}</p>
    {:else}
      <p class="note">{shared ? (owner ? t('totpLock.shareBody') : t('totpLock.shareUnlockHint')) : t('totpLock.desc')}</p>
      {#if shared}
        <!-- One line: the owner sees "locked in this collection" (plus the time left when unlocked); a member "locked here". -->
        <p class="state" role="status">{status.enabled && status.unlocked && owner ? `${t('totpLock.shareOn')} · ${stateText}` : stateText}</p>
      {:else}
        <p class="state" role="status">{t('totpLock.on')} · {stateText}</p>
      {/if}
      {#if !shared && status.shared_plain > 0}<p class="note">{t('totpLock.sharedPlainNew', { count: status.shared_plain })}</p>{/if}
      {#if !shared && status.mixed}<p class="note warn">{t('totpLock.mixed')}</p>{/if}
      {#if shared && owner && status.enabled && status.plain > 0}
        <p class="note warn">{t('totpLock.sharePlain', { count: status.plain })}
          <button type="button" class="linkish" onclick={() => needUnlocked(lockRest)}>{t('totpLock.shareLockRest')}</button></p>
      {/if}
      {#if owner && status.enabled && status.recovery === false}
        <p class="note warn">{t('totpLock.noRecoveryWarn')}</p>
      {/if}
      <div class="row">
        {#if status.enabled && status.unlocked}
          <Button label={t('totpLock.lockNow')} onclick={lockNow} />
        {:else if status.enabled}
          <Button label={t('totpLock.unlockBtn')} variant="primary" onclick={() => (unlocking = true)} />
        {/if}
        {#if owner && status.enabled}
          <Button label={t('totpLock.changeTitle')} onclick={() => go('change')} />
          <Button label={t('totpLock.disableBtn')} onclick={() => go('disable')} />
        {/if}
      </div>
      {#if owner && status.enabled}
        <div class="row">
          {#if status.recovery === false}
            <Button label={t('totpLock.createRecovery')} onclick={() => needUnlocked(() => go('newRecovery'))} />
          {:else if status.unlocked}
            <Button label={t('totpLock.newRecovery')} onclick={() => go('newRecovery')} />
          {/if}
        </div>
        <button type="button" class="linkish" onclick={() => go('recover')}>{t('totpLock.forgotTitle')}</button>
      {/if}
    {/if}

    {#if status && !shared && (mode === 'enable' || mode === 'status')}
      <label class="choice">{t('totpLock.unlockFor')}
        <select value={seconds} onchange={setSeconds}>
          {#each UNLOCK_CHOICES as choice (choice.value)}<option value={choice.value}>{t(choice.key)}</option>{/each}
        </select>
      </label>
    {/if}

    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <footer>
      {#if mode === 'recovery'}
        <Button type="submit" variant="primary" label={t('common.close')} disabled={!saved} />
      {:else if mode === 'status' || !status?.enabled}
        <Button label={t('common.close')} onclick={cancel} />
      {:else}
        <Button label={t('common.cancel')} onclick={cancel} />
      {/if}
      {#if status && mode === 'enable'}
        <Button type="submit" variant="primary" label={t('totpLock.enableBtn')} busy={busy} disabled={!first || !second} />
      {:else if mode === 'change'}
        <Button type="submit" variant="primary" label={t('totpLock.changeBtn')} busy={busy} disabled={!old || !first || !second} />
      {:else if mode === 'disable'}
        <Button type="submit" variant="danger" label={t('totpLock.disableBtn')} busy={busy} disabled={!old} />
      {:else if mode === 'recover' && status?.recovery !== false}
        <Button type="submit" variant="primary" label={t('totpLock.useRecovery')} busy={busy} disabled={!code.trim() || !first || !second} />
      {:else if mode === 'wipe'}
        <Button type="submit" variant="destructive" label={t('totpLock.forgotBtn')} busy={busy} disabled={!wordMatches} />
      {:else if mode === 'newRecovery'}
        <Button type="submit" variant="primary" label={status?.recovery === false ? t('totpLock.createRecovery') : t('totpLock.newRecovery')} busy={busy} />
      {/if}
    </footer>
  </form>
</div>
{#if unlocking}<TotpUnlockPrompt onclose={unlocked} {collectionId} {collectionName} />{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 45; background: var(--scrim); display: grid; place-items: center; }
  .sheet { width: min(500px, calc(100% - 32px)); border-radius: 18px; padding: 18px; display: grid; gap: 10px;
    background: color-mix(in srgb, var(--wash-base-opaque) 92%, transparent); }
  h2 { margin: 0; font: 600 18px var(--font-display); }
  .note { margin: 0; color: var(--text-muted); font-size: 12.5px; }
  .warn { color: var(--text); }
  .state { margin: 0; font-weight: 600; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; }
  .code { margin: 0; display: flex; flex-wrap: wrap; gap: 8px; font: 600 17px var(--font-mono, ui-monospace, monospace); user-select: text; }
  .chunk { padding: 4px 8px; border-radius: 8px; background: var(--group); letter-spacing: 0.08em; }
  .check { display: flex; gap: 8px; align-items: center; font-size: 13px; }
  .choice, .word { display: grid; gap: 4px; font-size: 13px; }
  select, input:not([type='checkbox']) { font: inherit; color: var(--text); background: var(--group); border: 1px solid var(--separator); border-radius: 8px; padding: 6px 8px; }
  .linkish { justify-self: start; border: 0; background: none; padding: 0; color: var(--link); cursor: pointer; font: inherit; font-size: 12.5px; }
  .error { color: var(--danger); margin: 0; }
  footer { display: flex; justify-content: flex-end; gap: 8px; }
</style>
