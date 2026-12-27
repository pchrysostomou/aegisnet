/** Where a sign-in has got to. Apart from the actions, because a `"use server"` file may export
 * nothing but functions. */
export interface SignInState {
  step: "password" | "code";
  error: string | null;
  /** As it was typed, so that nobody has to type it again. The password is, every time. */
  email?: string;
}

export const start: SignInState = { step: "password", error: null };
