# log-secret-redactor-fastest

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/0xsolsepatu/log-secret-redactor-fastest/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/0xsolsepatu/log-secret-redactor-fastest/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (a one-line import of `main.mjs`, Node.js 22, standard library
only) reads the single log file in
`/input` (or `$MAKEFUN_INPUT_DIR`) and writes the sanitized log to `/output`
(or `$MAKEFUN_OUTPUT_DIR`), replacing in exact order:

1. API keys `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`
2. Email addresses `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` with `[EMAIL]`
3. Card numbers `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`

Every other byte is left exactly as it was.

## How it is fast

- **Bytes, not decoded text.** Every character the patterns name is ASCII,
  and a byte ≥ 128 is a non-word character just like the non-ASCII character
  it belongs to, so matching on raw bytes gives the same matches as matching
  on decoded UTF-8. Reading/writing latin1 preserves every byte and skips
  UTF-8 decode/encode entirely.
- **Anchored candidate search for keys and emails.** Instead of letting a
  regex engine attempt a match at every position (the email pattern alone
  was ~85% of the plain three-`replace` reference's time on the 1.8 MB
  practice log), the entry anchors on a rare trigger with the native
  `Buffer.indexOf` search — `k_` for keys, `@` for emails — and validates
  and expands only around each candidate, reproducing the regexes' greedy,
  leftmost-match semantics exactly.
- **Unrolled card regex.** Cards keep a native regex `replace`, with each
  `\d{4}` unrolled to `\d\d\d\d` (identical language, faster in V8).
- Each pass runs on the previous pass's output, so a replacement written by
  an earlier pass takes part in later passes, as the brief requires.
