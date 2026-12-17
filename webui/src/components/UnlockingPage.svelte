<script>
  /** Windows Hello, security key and camera verification for this profile: status, set up, remove.
   *  Also the vault's key file / YubiKey (KeePass-style factors), "Always ask for the key file / YubiKey" and the
   *  duress password (DuressSection). */
  import { call } from '../lib/api.js';
  import { t } from '../lib/i18n.svelte.js';
  import { okOrToast, toast } from '../lib/toast.js';
  import Button from './Button.svelte';
  import CameraView from './CameraView.svelte';
  import DuressSection from './DuressSection.svelte';
  import FactorPrompt from './FactorPrompt.svelte';
  import PhraseCard from './PhraseCard.svelte';

  let { onclose, startHello = false } = $props();
  let hello = $state(null);
  let face = $state(null);
  let key = $state(null);
  let busy = $state('');
  let message = $state('');
  // Removing camera verification with a recovery phrase replaces the phrase: the new one is shown once here.
  let card = $state(null);
  let phraseNotes = $state([]);
  let started = false;
  let factors = $state(null);
  let slot = $state(2);
  let offerAlwaysAsk = $state(false);
  const keyfileSet = $derived(!!factors?.factors?.some((f) => f.kind === 'keyfile'));
  const yubikeySet = $derived(factors?.factors?.find((f) => f.kind === 'yubikey-hmac'));
  // "Always ask" is on for this vault: Windows Hello, the security key and the camera are not offered.
  const shortcutsOff = $derived(!!factors?.shortcuts_off);

  async function load() {
    const [h, f, k, x] = await Promise.all([call('hello_status'), call('face_status'), call('security_key_status'),
      call('factors_status')]);
    if (okOrToast(h, t('unlockingPage.helloReadFailed'))) hello = h;
    if (okOrToast(f, t('unlockingPage.cameraReadFailed'))) face = f;
    if (okOrToast(k, t('unlockingPage.securityKeyReadFailed'))) key = k;
    if (x?.ok) factors = x;
    else if (x && x.error?.code !== 'bridge') toast(t('factors.page.readFailed'), '', 'error');
  }

  async function run(method, kind, ...args) {
    if (busy) return;
    busy = kind;
    message = '';
    const result = await call(method, ...args);
    busy = '';
    offerAlwaysAsk = false;
    if (result.ok) {
      message = result.message;
      // A factor was added while Windows Hello, a security key or the camera still open the vault: ask, never switch.
      offerAlwaysAsk = !!result.offer_always_ask;
      if (result.phrase_card) {
        card = result.phrase_card;
        phraseNotes = Array.isArray(card.notes) ? card.notes.filter((n) => typeof n === 'string' && n) : [];
      }
    } else if (result.error.code === 'cancelled_notice') message = result.error.message;
    else if (result.error.code !== 'cancelled') toast(result.error.message, '', 'error');
    load();
  }

  $effect(() => {
    load().then(() => { if (startHello && !started) { started = true; run('hello_enable', 'hello'); } });
  });

  async function toggle(method, event) {
    const value = event.currentTarget.checked;
    await run(method, 'factors', value);
  }

  async function autoStart(event) {
    const result = await call('hello_auto_start', event.currentTarget.checked);
    if (okOrToast(result, t('unlockingPage.notSaved'))) hello = { ...hello, auto_start: result.auto_start };
  }
</script>

<div class="sheet glass" role="region" aria-label={t('unlockingPage.title')}>
  <header>
    <h2>{t('unlockingPage.title')}</h2>
    <button class="close" aria-label={t('common.close')} onclick={onclose}>✕</button>
  </header>
  {#if message}<p class="summary" role="status">{message}</p>{/if}
  {#if phraseNotes.length}
    <ul class="phrase-notes" aria-label={t('unlockingPage.phraseChanged')}>
      {#each phraseNotes as note, i (i)}<li>{note}</li>{/each}
    </ul>
  {/if}
  {#if card}
    {#key card.token}<PhraseCard {card} ondone={(text) => { card = null; if (text) message = text; }} />{/key}
  {/if}
  {#if factors && !card}
    <div class="section-label">{t('factors.page.section')}</div>
    <div class="group card">
      <p class="note">{factors.hint}</p>
      <FactorPrompt factors={[]} />
      <p class="status" class:success={keyfileSet}>{keyfileSet ? t('factors.page.keyFileSet') : t('factors.page.keyFileNone')}{#if keyfileSet && factors.keyfile_name} · {factors.keyfile_name}{/if}</p>
      <footer>
        {#if keyfileSet}<Button label={t('unlockingPage.remove')} variant="danger" onclick={() => run('factors_remove', 'factors', 'keyfile')} disabled={!!busy} />
        {:else}
          <Button label={t('factors.page.createKeyFile')} onclick={() => run('factors_create_keyfile', 'factors')} disabled={!!busy} />
          <Button label={t('factors.page.addKeyFile')} variant="primary" onclick={() => run('factors_add_keyfile', 'factors')} disabled={!!busy} />
        {/if}
      </footer>
      {#if keyfileSet}
        <label class="toggle"><input type="checkbox" checked={factors.remember} onchange={(e) => toggle('factors_set_remember', e)} disabled={!!busy} /> {t('factors.page.remember')}</label>
      {/if}
      <p class="status" class:success={!!yubikeySet}>{yubikeySet ? t('factors.page.yubikeySet', { slot: yubikeySet.slot ?? 2 }) : t('factors.page.yubikeyNone')}</p>
      <p class="note">{factors.yubikey_setup}</p>
      <footer>
        {#if yubikeySet}
          <Button label={t('unlockingPage.remove')} variant="danger" onclick={() => run('factors_remove', 'factors', 'yubikey-hmac')} disabled={!!busy} />
          <Button label={t('factors.page.checkBackup')} onclick={() => run('factors_check_backup_yubikey', 'factors')} disabled={!!busy} />
        {:else}
          <label class="slot">{t('factors.page.slot')}
            <select bind:value={slot} disabled={!!busy}><option value={2}>2</option><option value={1}>1</option></select>
          </label>
          <Button label={t('factors.page.addYubikey')} variant="primary" onclick={() => run('factors_add_yubikey', 'factors', Number(slot))} disabled={!!busy} />
        {/if}
      </footer>
      {#if yubikeySet}<p class="note">{t('factors.page.backupHint')}</p>{/if}
      {#if offerAlwaysAsk && !factors.always_ask}
        <div role="group" aria-label={t('factors.alwaysAskTitle')}>
          <p class="note">{t('factors.page.offerAlwaysAsk')}</p>
          <footer>
            <Button label={t('factors.page.offerAlwaysAskNo')} onclick={() => { offerAlwaysAsk = false; }} disabled={!!busy} />
            <Button label={t('factors.page.offerAlwaysAskYes')} variant="primary" onclick={() => run('factors_set_always_ask', 'factors', true)} disabled={!!busy} />
          </footer>
        </div>
      {/if}
      {#if keyfileSet || yubikeySet}
        <label class="toggle"><input type="checkbox" checked={factors.always_ask} onchange={(e) => toggle('factors_set_always_ask', e)} disabled={!!busy} /> {t('factors.alwaysAskTitle')}</label>
        <p class="note">{t('factors.page.alwaysAskNote')}</p>
      {/if}
    </div>
  {/if}
  {#if shortcutsOff && !card}
    <p class="summary" role="note">{t('factors.page.shortcutsOff')}</p>
  {:else if hello && !card}
    <div class="section-label">Windows Hello</div>
    <div class="group card">
      <p class="status {hello.tone}">{hello.status}</p>
      {#if hello.supported}
        <p class="note">{hello.guidance}</p>
        {#if hello.padding_note}<p class="note" role="note">{hello.padding_note}</p>{/if}
        {#if busy === 'hello'}<p class="note" role="status">{t('unlockingPage.helloPrompt')}</p>{/if}
        <label class="toggle"><input type="checkbox" checked={hello.auto_start} onchange={autoStart} /> {t('unlockingPage.helloAuto')}</label>
        <p class="note">{t('unlockingPage.helloManage')}</p>
        <footer>
          {#if hello.enabled || hello.incomplete}<Button label={t('unlockingPage.remove')} variant="danger" onclick={() => run('hello_disable', 'hello')} disabled={!!busy} />{/if}
          {#if !hello.enabled}<Button label={t('unlockingPage.helloEnable')} variant="primary" busy={busy === 'hello'} busyLabel={t('unlockingPage.waitingWindows')} onclick={() => run('hello_enable', 'hello')} disabled={!!busy || hello.incomplete} />{/if}
        </footer>
      {/if}
    </div>
  {/if}
  {#if key && !card && !shortcutsOff}
    <div class="section-label">{t('unlockingPage.securityKey')}</div>
    <div class="group card">
      <p class="status {key.tone}">{key.status}</p>
      <p class="note">{key.guidance}</p>
      {#if key.supported}
        {#if busy === 'key'}<p class="note" role="status">{t('unlockingPage.securityKeyPrompt')}</p>{/if}
        <footer>
          {#if key.enabled || key.incomplete}<Button label={t('unlockingPage.remove')} variant="danger" onclick={() => run('security_key_disable', 'key')} disabled={!!busy} />{/if}
          {#if !key.enabled}<Button label={t('unlockingPage.securityKeySetUp')} variant="primary" busy={busy === 'key'} busyLabel={t('unlockingPage.waitingWindows')} onclick={() => run('security_key_enable', 'key')} disabled={!!busy || key.incomplete} />{/if}
        </footer>
      {/if}
    </div>
  {/if}
  {#if face && !card && (!shortcutsOff || face.enabled || face.incomplete)}
    <div class="section-label">{t('unlockingPage.camera')}</div>
    <div class="group card">
      <p class="status {face.tone}">{face.status}</p>
      {#if face.supported}
        <p class="note">{t('unlockingPage.cameraNote')}</p>
        <footer>
          {#if face.enabled || face.incomplete}<Button label={t('unlockingPage.remove')} variant="danger" onclick={() => run('face_disable', 'face')} disabled={!!busy} />{/if}
          {#if !face.enabled}<Button label={t('unlockingPage.cameraSetUp')} variant="primary" onclick={() => run('face_enable', 'face')} disabled={!!busy || face.incomplete} />{/if}
        </footer>
      {/if}
    </div>
  {/if}
  {#if !card}<DuressSection />{/if}
</div>
{#if busy === 'face'}<CameraView title={t('unlockingPage.cameraSetUp')} mode="enroll" />{/if}

<style>
  .sheet {
    position: absolute; inset: 10px; z-index: 32; border-radius: 18px; padding: 16px 18px; overflow-y: auto;
    background: color-mix(in srgb, var(--wash-base-opaque) 92%, transparent);
  }
  header { display: flex; align-items: center; }
  h2 { margin: 0; flex: 1; font: 600 18px var(--font-display); }
  .close { background: none; border: none; color: var(--text-muted); cursor: pointer; }
  .card { padding: 14px; display: grid; gap: 8px; }
  .status { margin: 0; font-weight: 600; }
  .status.success { color: #34C759; }
  .status.danger { color: var(--danger); }
  .slot { display: flex; gap: 6px; align-items: center; font-size: 13px; margin-right: auto; }
  .note { margin: 0; color: var(--text-muted); font-size: 12.5px; white-space: pre-line; }
  .summary { padding: 8px 12px; border-radius: 10px; background: color-mix(in srgb, var(--accent) 14%, transparent); }
  .phrase-notes { margin: 0; padding: 8px 12px 8px 28px; border-radius: 10px; font-size: 12.5px;
    background: color-mix(in srgb, var(--warning) 14%, transparent); display: grid; gap: 4px; }
  .toggle { display: flex; gap: 8px; align-items: center; font-size: 13px; }
  footer { display: flex; justify-content: flex-end; gap: 8px; }
</style>
