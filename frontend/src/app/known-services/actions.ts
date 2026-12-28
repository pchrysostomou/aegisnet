"use server";

import { revalidatePath } from "next/cache";

import { ApiError } from "@/lib/api/client";
import { forgetService } from "@/lib/api/inventory";
import { text } from "@/lib/form";
import { signInAgainIfEnded } from "@/lib/session-ended";

/** Have a service reported again. Whoever finds it gone already wanted just that. */
export async function reportAgain(
  _previous: string | null,
  form: FormData,
): Promise<string | null> {
  try {
    await forgetService(text(form, "id"));
  } catch (error) {
    signInAgainIfEnded(error, "/known-services");
    const gone = error instanceof ApiError && error.isNotFound;
    if (!gone) return "That was not saved. Try again.";
  }
  revalidatePath("/known-services");
  return null;
}
