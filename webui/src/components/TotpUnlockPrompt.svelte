<script>
  /** The 2FA password prompt: unlocks 2FA codes for this device's relock time. The password leaves the page
   *  as soon as the call is sent. onclose(true) after a successful unlock, onclose(false) on cancel.
   *  With collectionId it unlocks that shared collection's 2FA lock (its password comes from the owner). */
  import { dialog } from '../lib/dialog.js';
  import { t } from '../lib/i18n.svelte.js';
  import { call } from '../lib/api.js';
  import { UNLOCKED_EVENT, passwordError } from '../lib/totpLock.js';
  import Button from './Button.svelte';
  import Field from './Field.svelte';

  let { onclose, collectionId = null, collectionName = '' } = $props();
  const title = $derived(collectionId ? t('totpLock.shareUnlockTitle', { name: collectionName }) : t('totpLock.unlockTitle'));
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  $effect(() => () => { password = ''; });

  async function submit(event) {
    event.preventDefault();
    if (busy || !password) return;
    busy = true; error = '';
    const pending = collectionId ? call('totp_share_lock_unlock', collectionId, password) : call('totp_lock_unlock', password);
    password = '';
    const result = await pending;
    busy = false;
    if (result.ok) { window.dispatchEvent(new CustomEvent(UNLOCKED_EVENT)); onclose(true); return; }
    if (result.error?.code !== 'cancelled') error = passwordError(result);
  }
</script>

<div class="scrim" role="dialog" aria-modal="true" use:dialog={{ onescape: () => onclose(false) }} aria-label={title}>
  <form class="sheet glass" onsubmit={submit}>
    <h2>{title}</h2>
    {#if collectionId}<p class="note">{t('totpLock.shareUnlockHint')}</p>{/if}
    <div class="group">
      <Field label={t('totpLock.password')} type="password" bind:value={password} autofocus autocomplete="current-password" />
    </div>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <footer>
      <Button label={t('common.cancel')} onclick={() => onclose(false)} />
      <Button type="submit" variant="primary" label={t('totpLock.unlockBtn')} busy={busy} disabled={!password} />
    </footer>
  </form>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 46; background: var(--scrim); display: grid; place-items: center; }
  .sheet { width: min(420px, calc(100% - 32px)); border-radius: 18px; padding: 18px; display: grid; gap: 10px;
    background: color-mix(in srgb, var(--wash-base-opaque) 92%, transparent); }
  .note { margin: 0; color: var(--text-muted); font-size: 12.5px; }
  h2 { margin: 0; font: 600 18px var(--font-display); }
  .error { color: var(--danger); margin: 0; }
  footer { display: flex; justify-content: flex-end; gap: 8px; }
</style>
