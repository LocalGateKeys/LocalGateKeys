<script>
  /** "Recently generated" under the generator (contract 2026-12-01, G9): the passwords taken from the generator in
   *  the last 30 days, kept only on this device. The list from Python never carries values; Show asks for one
   *  value at a time, and every shown value is dropped when the page is hidden, the vault locks or the sheet closes.
   *  `refresh` changes after a copy in the generator so a new entry appears. */
  import { call, on } from '../lib/api.js';
  import { lang, t } from '../lib/i18n.svelte.js';
  import { notice, okOrToast } from '../lib/toast.js';
  import Button from './Button.svelte';
  import Modal from './Modal.svelte';

  let { refresh = 0, oncopied = undefined } = $props();

  const MASK = '••••••••';
  let entries = $state([]);
  let revealed = $state({}); // id -> value, only while shown
  let status = $state('');
  let confirming = $state(false);

  function hideAll() { revealed = {}; }

  async function load() {
    const result = await call('generator_history');
    if (!result?.ok) { entries = []; hideAll(); return; }
    entries = Array.isArray(result.entries) ? result.entries : [];
    const kept = {};
    for (const entry of entries) if (entry.id in revealed) kept[entry.id] = revealed[entry.id];
    revealed = kept;
  }

  $effect(() => {
    void refresh;
    load();
  });

  $effect(() => {
    const offLock = on('vault.locked', () => { hideAll(); entries = []; });
    const onHidden = () => { if (document.visibilityState === 'hidden') hideAll(); };
    document.addEventListener('visibilitychange', onHidden);
    return () => {
      if (typeof offLock === 'function') offLock();
      document.removeEventListener('visibilitychange', onHidden);
      hideAll();
    };
  });

  function host(origin) {
    try { return new URL(origin).host; } catch { return origin; }
  }

  function site(entry) {
    if (entry.origin) return host(entry.origin);
    return entry.label || t('genHistory.noSite');
  }

  function when(seconds) {
    const diff = Math.round(Number(seconds) - Date.now() / 1000);
    const steps = [[60, 'second'], [3600, 'minute'], [86400, 'hour'], [Infinity, 'day']];
    let unit = 'second', value = diff;
    for (const [limit, name] of steps) {
      unit = name;
      if (Math.abs(diff) < limit) break;
    }
    if (unit === 'minute') value = Math.round(diff / 60);
    else if (unit === 'hour') value = Math.round(diff / 3600);
    else if (unit === 'day') value = Math.round(diff / 86400);
    try {
      return new Intl.RelativeTimeFormat(lang(), { numeric: 'auto' }).format(value, unit);
    } catch {
      return new Intl.RelativeTimeFormat('en', { numeric: 'auto' }).format(value, unit);
    }
  }

  async function toggle(entry) {
    if (entry.id in revealed) {
      const { [entry.id]: _gone, ...rest } = revealed;
      revealed = rest;
      return;
    }
    const result = await call('generator_history_reveal', entry.id);
    if (!okOrToast(result, t('genHistory.gone'))) { load(); return; }
    revealed = { ...revealed, [entry.id]: result.value };
    status = '';
    status = t('genHistory.a11yRevealed');
  }

  async function copy(entry) {
    const result = await call('generator_history_copy', entry.id);
    if (!okOrToast(result, t('home.notCopied'))) { load(); return; }
    notice(result);
    oncopied?.(Number(result.clear_seconds) || 0);
  }

  async function remove(entry) {
    const result = await call('generator_history_delete', entry.id);
    if (!okOrToast(result, t('genHistory.gone'))) return;
    status = t('genHistory.deleted');
    load();
  }

  async function clearAll() {
    confirming = false;
    const result = await call('generator_history_clear');
    if (!okOrToast(result, t('genHistory.gone'))) return;
    hideAll();
    status = t('genHistory.cleared');
    load();
  }
</script>

{#if entries.length}
  <section class="history" aria-labelledby="gen-history-title">
    <div class="head">
      <h3 class="section-label" id="gen-history-title">{t('genHistory.title')}</h3>
      <Button label={t('genHistory.clearAll')} variant="link" onclick={() => (confirming = true)} />
    </div>
    <ul class="group" aria-label={t('genHistory.a11yList')}>
      {#each entries as entry (entry.id)}
        {@const name = site(entry)}
        {@const shown = entry.id in revealed}
        <li class="row">
          <div class="text">
            <span class="sr-only">{shown ? t('genHistory.a11yRevealed') : t('genHistory.a11yRow', { site: name, time: when(entry.created_at) })}</span>
            <span class="value mono" class:masked={!shown} aria-hidden="true">{shown ? revealed[entry.id] : MASK}</span>
            <span class="meta" aria-hidden="true">{entry.origin ? t('genHistory.madeFor', { site: name }) : name} · {when(entry.created_at)}</span>
          </div>
          <div class="buttons">
            <Button label={shown ? t('genHistory.hide') : t('genHistory.reveal')}
              ariaLabel={shown ? t('genHistory.a11yHide', { site: name }) : t('genHistory.a11yReveal', { site: name })}
              onclick={() => toggle(entry)} />
            <Button label={t('genHistory.copy')} ariaLabel={t('genHistory.a11yCopy', { site: name })} onclick={() => copy(entry)} />
            <Button label={t('genHistory.delete')} ariaLabel={t('genHistory.a11yDelete', { site: name })} onclick={() => remove(entry)} />
          </div>
        </li>
      {/each}
    </ul>
    <p class="note">{t('genHistory.note')}</p>
  </section>
{/if}
<p class="sr-only" aria-live="polite">{status}</p>
{#if confirming}
  <Modal title={t('genHistory.clearConfirm')} allowLabel={t('genHistory.clearAll')} denyLabel={t('common.cancel')} danger
    onanswer={(yes) => { if (yes) clearAll(); else confirming = false; }} />
{/if}

<style>
  .history { margin-top: 14px; }
  .head { display: flex; align-items: center; justify-content: space-between; }
  h3 { margin: 0; }
  ul { list-style: none; margin: 6px 0 0; padding: 0; }
  .row { display: flex; align-items: center; gap: 10px; padding: 8px 14px; }
  .row + .row { border-top: 1px solid var(--separator); }
  .text { flex: 1; min-width: 0; display: grid; gap: 2px; }
  .value { overflow-wrap: anywhere; user-select: text; }
  .value.masked { user-select: none; letter-spacing: 2px; }
  .mono { font-family: var(--font-mono); }
  .meta { color: var(--text-muted); font-size: 12px; overflow-wrap: anywhere; }
  .buttons { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .note { color: var(--text-muted); font-size: 12px; margin: 6px 2px 0; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
