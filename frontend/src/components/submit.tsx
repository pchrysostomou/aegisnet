import type { ReactNode } from "react";

/**
 * The button of a form that is sent once: while the answer is on its way another press does
 * nothing, nor does Enter in a field, which a browser turns into a press.
 *
 * It says so and is not switched off. A button that is switched off lets go of the keyboard, and
 * whoever pressed it would stand at the top of the page when the answer is that they try again.
 */
export function Submit({
  pending,
  label,
  className,
  children,
}: Readonly<{ pending: boolean; label?: string; className?: string; children: ReactNode }>) {
  return (
    <button
      type="submit"
      className={className}
      aria-label={label}
      aria-disabled={pending}
      onClick={(event) => {
        if (pending) event.preventDefault();
      }}
    >
      {children}
    </button>
  );
}
