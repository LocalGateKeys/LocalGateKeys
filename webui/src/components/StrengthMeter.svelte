<script>
  /** Strength of a new master password: a five-step bar and one plain hint (audit H4).
   *  Python estimates it locally (master_password_strength); the result holds no part of the password. */
  import { t } from '../lib/i18n.svelte.js';
  import { call } from '../lib/api.js';

  let { password = '' } = $props();
  let result = $state(null);
  let seq = 0;

  $effect(() => {
    const value = password;
    const mine = ++seq;
    if (!value) { result = null; return undefined; }
    const timer = setTimeout(async () => {
      const r = await call('master_password_strength', value);
      if (mine === seq && r.ok) result = r;
    }, 200);
    return () => clearTimeout(timer);
  });

  const score = $derived(result ? Math.max(0, Math.min(4, Number(result.score) || 0)) : -1);
  const tone = $derived(score >= 3 ? 'good' : score === 2 ? 'fair' : 'weak');
</script>

<div class="strength" aria-live="polite">
  {#if result}
    <div class="bar {tone}" role="meter" aria-label={t('masterStrength.label')} aria-valuemin="0" aria-valuemax="4"
      aria-valuenow={score} aria-valuetext={result.label}>
      {#each [0, 1, 2, 3, 4] as step (step)}<span class:on={step <= score}></span>{/each}
    </div>
    <p class="line"><strong>{result.label}</strong>{result.label ? ' · ' : ''}{result.hint}</p>
  {:else}
    <p class="line">{t('masterStrength.tip')}</p>
  {/if}
</div>

<style>
  .strength { width: 100%; display: grid; gap: 4px; padding: 2px 4px 0; }
  .bar { display: grid; grid-template-columns: repeat(5, 1fr); gap: 4px; }
  .bar span { height: 5px; border-radius: 3px; background: var(--separator); }
  .bar.weak span.on { background: var(--danger); }
  .bar.fair span.on { background: var(--warning); }
  .bar.good span.on { background: var(--success); }
  .line { margin: 0; font-size: 12px; color: var(--text-muted); text-align: left; }
  .line strong { color: var(--text); font-weight: 600; }
</style>
