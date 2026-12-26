/** A form field, or "" when the caller sent something that is not text: a `File` here means a
 * hand-made request rather than one of this app's forms. */
export function text(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}
