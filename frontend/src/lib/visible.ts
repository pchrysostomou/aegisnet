/**
 * Characters that change what text says without appearing in it (T-4.4).
 *
 * The dashboard renders three kinds of hostile string: a note an analyst typed about an attack,
 * a summary a language model wrote about attacker-controlled input, and values lifted straight
 * out of a sensor's logs. A note loses its control characters before it is stored
 * (`domain/incidents.clean_note_body`) and, like a value from a log, keeps its *formatting*
 * characters, deliberately, because evidence is not edited. A model's answer is evidence of
 * nothing and has lost both since ADR-041 (`domain/briefs/schema._clean`); a brief that was stored
 * before that still has them.
 *
 * That leaves characters which are invisible and yet load-bearing. `U+202E` reverses the reading
 * order of everything after it, so a note recording `evil.test` can be made to read as something
 * reassuring while the stored bytes stay what they were. `U+200B` splits a word that a reader
 * searches for. `U+2066`–`U+2069` isolate a run so it renders out of place. `U+E0020`–`U+E007F`
 * are a second alphabet nobody sees, in which a whole sentence fits between two letters.
 *
 * Nothing here can *run* — the renderer builds elements and never an HTML string (ADR-027), and
 * a browser suite asserts it. This is about a different failure: text that reads wrongly. So the
 * characters are **written out rather than stripped**, in exactly the notation and from exactly
 * the same list as `backend/src/aegisnet/domain/text.py`, because the same note is read on
 * this screen and in the exported document and the two must not tell different stories. A case
 * about somebody who used one of these has to show that they did.
 *
 * `backend/tests/security/test_report_safety.py` compiles the class below and the report's own
 * and fails if the two lists ever diverge.
 */

/** What Unicode calls default-ignorable, less U+FE00–FE0F: every other emoji carries one of those,
 * and they change nothing but its colour.
 *
 * Written as escapes, not as the characters themselves: ESLint's `no-irregular-whitespace`
 * rejects a literal U+200B or U+FEFF in source (and is right to — a reviewer cannot see one).
 * The marks come first because ESLint reads one that follows a letter as part of that letter. */
const INVISIBLE =
  /[\u034F\u17B4\u17B5\u180B-\u180F\u00AD\u061C\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;

/** `text` with every invisible formatting character replaced by its own code point, written out.
 *
 * Idempotent: the replacement contains no character it matches. */
export function visible(text: string): string {
  return text.replace(INVISIBLE, (character) => {
    const point = character.codePointAt(0) ?? 0;
    return `<U+${point.toString(16).toUpperCase().padStart(4, "0")}>`;
  });
}
