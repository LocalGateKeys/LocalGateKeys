// Checks a typed 24-word recovery phrase before it is sent (audit H3): the word count, words that are not on
// the BIP39 list, and the phrase's built-in checksum. Python checks it again; nothing here is stored.
import listText from '../../../src/localvault/assets/bip39_english.txt?raw';

export const PHRASE_WORDS = 24;
const WORDS = listText.split(/\s+/).filter(Boolean);
const INDEX = new Map(WORDS.map((word, index) => [word, index]));

/** The words in typed text: any spaces, line breaks or capitals; "1." style numbering and commas dropped. */
export function phraseWords(text) {
  return String(text ?? '')
    .normalize('NFKD')
    .toLowerCase()
    .split(/[\s,;]+/)
    .map((token) => token.replace(/^[.)\-:]+|[.)\-:]+$/g, ''))
    .filter((token) => token && !/^\d+$/.test(token));
}

/** {words, unknown: [{position (1-based), word}]} for the typed text. */
export function checkPhrase(text) {
  const words = phraseWords(text);
  const unknown = [];
  words.forEach((word, i) => { if (!INDEX.has(word)) unknown.push({ position: i + 1, word }); });
  return { words, unknown };
}

/** True when 24 known words carry a matching checksum; null when the browser cannot hash (Python still checks). */
export async function checksumMatches(words) {
  if (words.length !== PHRASE_WORDS || words.some((w) => !INDEX.has(w))) return false;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  let bits = 0n;
  for (const word of words) bits = (bits << 11n) | BigInt(INDEX.get(word));
  const checksum = Number(bits & 0xffn);
  let entropy = bits >> 8n;
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i -= 1) { bytes[i] = Number(entropy & 0xffn); entropy >>= 8n; }
  try {
    const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
    return digest[0] === checksum;
  } catch {
    return null;
  } finally {
    bytes.fill(0);
  }
}
