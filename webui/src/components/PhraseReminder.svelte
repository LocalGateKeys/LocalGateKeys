<script>
  /** Main-window reminder while this vault has no recovery phrase (audit H2). "Remind me later" hides it for a
   *  week on this PC; it comes back until a phrase exists. Python decides through the setup guide's phrase step. */
  import { t } from '../lib/i18n.svelte.js';
  import { call, on } from '../lib/api.js';
  import { recall, remember } from '../lib/remember.js';

  // stamp: changes when a page opens or closes, so a phrase made on the recovery page is picked up at once.
  let { onroute, stamp = 0 } = $props();
  const LATER_KEY = 'phraseReminderUntil';
  const LATER_MS = 7 * 24 * 60 * 60 * 1000;
  let missing = $state(false);
  let seq = 0;

  async function load() {
    const mine = ++seq;
    const result = await call('onboarding_state');
    if (mine !== seq) return;
    const step = result.ok && Array.isArray(result.steps) ? result.steps.find((s) => s.key === 'phrase') : null;
    missing = !!step && step.state !== 'done';
  }

  $effect(() => {
    void stamp;
    load();
  });

  $effect(() => {
    const off = on('items.changed', load);
    const focus = () => load();
    window.addEventListener('focus', focus);
    return () => { off(); window.removeEventListener('focus', focus); };
  });

  let hiddenUntil = $state(Number(recall(LATER_KEY, 0)) || 0);
  const shown = $derived(missing && hiddenUntil <= Date.now());

  function later() {
    hiddenUntil = Date.now() + LATER_MS;
    remember(LATER_KEY, hiddenUntil);
  }

  function create() {
    onroute?.('recovery', { initial: 'phrase' });
  }
</script>

{#if shown}
  <div class="banner" role="status" aria-label={t('phraseReminder.label')}>
    <span class="icon" aria-hidden="true">!</span>
    <p>{t('phraseReminder.text')}</p>
    <button type="button" class="later" onclick={later}>{t('phraseReminder.later')}</button>
    <button type="button" class="go" onclick={create}>{t('phraseReminder.create')}</button>
  </div>
{/if}

<style>
  .banner {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; margin: 0 0 8px; padding: 8px 12px;
    border-radius: 12px; border: 1px solid var(--warning);
    background: color-mix(in srgb, var(--warning) 14%, var(--wash-base));
  }
  .icon {
    flex: none; width: 20px; height: 20px; border-radius: 50%; display: grid; place-items: center;
    background: var(--warning); color: #1b1300; font-weight: 700; font-size: 13px;
  }
  p { margin: 0; flex: 1 1 240px; min-width: 0; font-size: 13px; color: var(--text); }
  button {
    flex: none; height: 28px; padding: 0 14px; border-radius: 999px; cursor: pointer; font: inherit; font-size: 13px;
    font-weight: 600;
  }
  .later { border: 1px solid var(--glass-border); background: var(--glass); color: var(--text); }
  .later:hover { background: var(--glass-hover); }
  .go { border: 1px solid var(--accent); background: var(--accent); color: var(--on-accent); }
  .go:hover { background: var(--accent-hover); }
</style>
