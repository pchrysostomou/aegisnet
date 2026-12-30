import { whoIsSignedIn } from "@/lib/session";
import { hasEnded } from "@/lib/session-ended";

export const dynamic = "force-dynamic";

/** The id of whoever is signed in now, for a page that the browser had kept (`restored.tsx`). `401`
 * is nobody, and `503` says that the API could not be asked. */
export async function GET() {
  const headers = { "Cache-Control": "no-store" };
  try {
    return new Response((await whoIsSignedIn()).id, { headers });
  } catch (error) {
    return new Response(null, { status: hasEnded(error) ? 401 : 503, headers });
  }
}
