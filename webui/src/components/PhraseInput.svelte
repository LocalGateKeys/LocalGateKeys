<script>
  /** The 24-word recovery phrase as visible text (Hide covers it): a live "x of 24 words" count and the words that
   *  are not on the word list, so a typo shows before anything is sent (audit H3). The caller wipes ``value``. */
  import { t } from '../lib/i18n.svelte.js';
  import { PHRASE_WORDS, checkPhrase } from '../lib/recoveryPhrase.js';

  let { label, value = $bindable(''), autofocus = false } = $props();
  const id = `p-${Math.random().toString(36).slice(2, 9)}`;
  let hidden = $state(false);
  let area = $state();
  const check = $derived(checkPhrase(value));
  // A word still being typed at the end is not flagged until a space follows it.
  const typing = $derived(/\S$/.test(value ?? ''));
  const flagged = $derived(check.unknown.filter((u) => !(typing && u.position === check.words.length)));

  $effect(() => { if (autofocus && area) area.focus(); });
</script>

<div class="phrase">
  <div class="head">
    <label for={id}>{label}</label>
    <button type="button" class="reveal" aria-pressed={hidden} onclick={() => (hidden = !hidden)}>
      {hidden ? t('field.show') : t('field.hide')}
    </button>
  </div>
  <textarea {id} bind:this={area} bind:value rows="4" class:masked={hidden} spellcheck="false" autocomplete="off"
    autocapitalize="off" aria-describedby="{id}-count {id}-help" aria-invalid={flagged.length > 0}></textarea>
  <p class="help" id="{id}-help">{t('phraseInput.help')}</p>
  <p class="count" id="{id}-count" class:done={check.words.length === PHRASE_WORDS} aria-live="polite">
    {t('phraseInput.count', { count: check.words.length, total: PHRASE_WORDS })}
  </p>
  {#if flagged.length}
    <p class="bad" role="status">{t('phraseInput.unknown', {
      words: flagged.map((u) => t('phraseInput.wordAt', { position: u.position, word: hidden ? '…' : u.word })).join(', '),
    })}</p>
  {/if}
</div>

<style>
  .phrase { display: grid; gap: 4px; padding: var(--row-pad); }
  .head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  label { color: var(--text-muted); font-size: 13px; }
  .reveal { background: none; border: none; color: var(--link); cursor: pointer; font: inherit; font-size: 12.5px; }
  textarea {
    width: 100%; box-sizing: border-box; resize: vertical; min-height: 72px;
    font: 14px/1.5 var(--font-mono); color: var(--text); background: var(--group);
    border: 1px solid var(--separator); border-radius: 8px; padding: 8px;
  }
  textarea.masked { -webkit-text-security: disc; }
  .help, .count { margin: 0; font-size: 12px; color: var(--text-muted); }
  .count.done { color: var(--success); }
  .bad { margin: 0; font-size: 12.5px; color: var(--danger); }
</style>
