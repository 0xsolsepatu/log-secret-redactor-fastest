// Fastest Log Secret Redactor: Mask PII & Keys
//
// Replaces, in this exact order, on the whole input:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                     -> [CARD]
// leaving every other byte untouched.
//
// Strategy (measured against the plain three-replace reference on the
// 1.8 MB practice log; the email regex alone was ~85% of its time):
//   - Work on raw bytes. Every character the patterns name is ASCII, and
//     a byte >= 128 is a non-word character exactly like the non-ASCII
//     character it belongs to, so byte-wise matching gives the same
//     matches as text-wise matching on valid UTF-8. Reading and writing
//     latin1 keeps every byte identical (no UTF-8 decode/encode at all).
//   - Keys and emails are found by anchoring on a rare trigger byte with
//     the native Buffer.indexOf search ("k_" for keys, "@" for emails)
//     and validating/expanding only around each candidate, instead of
//     letting a regex engine try to match at every position.
//   - Cards keep a native regex replace, with \d{4} unrolled to
//     \d\d\d\d (identical language, measurably faster in V8).
// Each pass runs on the previous pass's output, so replacements written
// by an earlier pass take part in later passes, as the brief requires.
// main.ts is a one-line import of this file, as the rules allow, so the
// bulk of the code is parsed as plain JavaScript, not type-stripped.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character-class bit flags per byte:
//   1 = key body [A-Za-z0-9_-]
//   2 = email local part [A-Za-z0-9._%+-]
//   4 = email domain [A-Za-z0-9.-]
//   8 = letter [A-Za-z]
const cls = new Uint8Array(256);
for (let c = 48; c <= 57; c++) cls[c] = 7; // 0-9: key + local + domain
for (let c = 65; c <= 90; c++) cls[c] = 15; // A-Z: all four
for (let c = 97; c <= 122; c++) cls[c] = 15; // a-z: all four
cls[95] = 3; // _ : key + local
cls[45] = 7; // - : key + local + domain
cls[46] = 6; // . : local + domain
cls[37] = 2; // % : local
cls[43] = 2; // + : local

const KEY_NEEDLE = Buffer.from('k_');

// Pass 1: API keys. A key is sk_, pk_ or mfk_ followed by at least 12
// key-body characters, taken greedily; it may start inside a word.
// Anchoring on "k_" finds every possible key: the byte before it decides
// the prefix (s/p for sk_/pk_, "mf" for mfk_). If the body after a
// candidate is shorter than 12, no key starts there, and the search
// resumes one byte later so a later prefix inside the same run of
// key-body characters is still found.
function redactKeys(b) {
  const n = b.length;
  let out = null;
  let pos = 0;
  let last = 0;
  let from = 0;
  for (;;) {
    const k = b.indexOf(KEY_NEEDLE, from);
    if (k < 0) break;
    let start = -1;
    const prev = k > 0 ? b[k - 1] : 0;
    if (prev === 115 || prev === 112) start = k - 1; // sk_ or pk_
    else if (prev === 102 && k > 1 && b[k - 2] === 109) start = k - 2; // mfk_
    if (start < last) {
      from = k + 1;
      continue;
    }
    let end = k + 2;
    while (end < n && (cls[b[end]] & 1)) end++;
    if (end - k >= 14) {
      // at least 12 body characters after the underscore
      if (!out) out = Buffer.allocUnsafe(n); // [KEY] is shorter than any key
      pos += b.copy(out, pos, last, start);
      out[pos] = 91; // [
      out[pos + 1] = 75; // K
      out[pos + 2] = 69; // E
      out[pos + 3] = 89; // Y
      out[pos + 4] = 93; // ]
      pos += 5;
      last = end;
      from = end;
    } else {
      from = k + 1;
    }
  }
  if (!out) return b;
  pos += b.copy(out, pos, last, n);
  return out.subarray(0, pos);
}

// Pass 2: emails. Anchoring on "@": for a given "@", the regex match (if
// any) starts at the beginning of the maximal run of local-part
// characters ending at the "@" (never before the end of the previous
// match) and ends after the last dot in the maximal domain run that is
// followed by at least two letters, taking those letters greedily. That
// is exactly what the greedy [A-Za-z0-9.-]+\.[A-Za-z]{2,} backtracks to:
// the longest domain prefix, i.e. the latest usable dot. If this "@"
// yields no match, the search resumes after it; a match using a later
// "@" is then found with its own local run.
function redactEmails(b) {
  const n = b.length;
  let out = null;
  let pos = 0;
  let last = 0;
  let from = 0;
  for (;;) {
    const at = b.indexOf(64, from); // '@'
    if (at < 0) break;
    let start = at;
    while (start > last && (cls[b[start - 1]] & 2)) start--;
    if (start === at) {
      from = at + 1;
      continue;
    }
    let domEnd = at + 1;
    while (domEnd < n && (cls[b[domEnd]] & 4)) domEnd++;
    let end = -1;
    for (let dot = domEnd - 1; dot > at + 1; dot--) {
      if (b[dot] !== 46) continue; // '.'
      let t = dot + 1;
      while (t < domEnd && (cls[b[t]] & 8)) t++;
      if (t - dot >= 3) {
        end = t; // dot plus at least two letters
        break;
      }
    }
    if (end < 0) {
      from = at + 1;
      continue;
    }
    if (!out) {
      // [EMAIL] is 7 bytes and the shortest email is 6, so the output
      // grows by at most one byte per six input bytes.
      out = Buffer.allocUnsafe(n + (n >> 2) + 16);
    }
    pos += b.copy(out, pos, last, start);
    out[pos] = 91; // [
    out[pos + 1] = 69; // E
    out[pos + 2] = 77; // M
    out[pos + 3] = 65; // A
    out[pos + 4] = 73; // I
    out[pos + 5] = 76; // L
    out[pos + 6] = 93; // ]
    pos += 7;
    last = end;
    from = end;
  }
  if (!out) return b;
  pos += b.copy(out, pos, last, n);
  return out.subarray(0, pos);
}

// Pass 3: cards, /\b(?:\d{4}[- ]?){3}\d{4}\b/g with each \d{4} unrolled.
const CARD = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const names = readdirSync(inputDir);
const name = names.find((x) => x.endsWith('.in')) || names[0];
const input = readFileSync(inputDir + '/' + name);
const text = redactEmails(redactKeys(input)).toString('latin1');
const outputName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync(outputDir + '/' + outputName, text.replace(CARD, '[CARD]'), 'latin1');
