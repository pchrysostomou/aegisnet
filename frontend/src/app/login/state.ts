/** Where a sign-in has got to. Apart from the actions, because a `"use server"` file may export
 * nothing but functions. */
export interface SignInState {
  step: "password" | "code";
  error: string | null;
}

export const start: SignInState = { step: "password", error: null };
