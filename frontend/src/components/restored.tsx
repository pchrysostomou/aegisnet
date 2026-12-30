"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** Safari keeps whole pages for its Back button and shows them again as they were, also to whoever
 * sits there once somebody has signed out. Such a page is asked for anew: it leads to the sign-in
 * page or shows what is true now, and what was typed on it stays. */
export function Restored() {
  const router = useRouter();
  useEffect(() => {
    const askAnew = (event: PageTransitionEvent) => {
      if (event.persisted) router.refresh();
    };
    window.addEventListener("pageshow", askAnew);
    return () => window.removeEventListener("pageshow", askAnew);
  }, [router]);
  return null;
}
