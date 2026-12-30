/** A form field, or "" when the caller sent something that is not text: a `File` here means a
 * hand-made request rather than one of this app's forms. */
export function text(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

/** What a script of this app sends along when it asks for something and is not a form of Next's.
 * A page from elsewhere cannot send it: its browser asks here first whether it may, and nobody
 * says yes. */
export const BY_SCRIPT = "x-requested-with";
