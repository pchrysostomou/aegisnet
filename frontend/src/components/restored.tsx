"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** Who is signed in now: an id, "" for nobody, or `null` while the API cannot say. */
async function whoIsHere(): Promise<string | null> {
  try {
    // Without a session the answer is the way to the sign-in page, and there is no need to go there.
    const answer = await fetch("/api/whoami", { redirect: "manual" });
    if (answer.status >= 500) return null;
    return answer.ok ? await answer.text() : "";
  } catch {
    return null;
  }
}

/** Safari keeps whole pages for its Back button and shows them again as they were, also to whoever
 * sits there once somebody has signed out. `reader` is who this page was drawn for.
 *
 * When they come back themselves, it shows what is true now, and what they typed on it stays. For
 * anybody else it is loaded anew, and nothing on it stays. While the API is away there is nothing
 * else to show, and the page is left as it is. */
export function Restored({ reader }: Readonly<{ reader: string | null }>) {
  const router = useRouter();
  useEffect(() => {
    const askAnew = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      void whoIsHere().then((here) => {
        if (here === null) return;
        if (here && here === reader) router.refresh();
        else window.location.reload();
      });
    };
    window.addEventListener("pageshow", askAnew);
    return () => window.removeEventListener("pageshow", askAnew);
  }, [reader, router]);
  return null;
}
