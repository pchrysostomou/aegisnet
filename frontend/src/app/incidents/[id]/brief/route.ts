import { ApiError } from "@/lib/api/client";
import { generateBrief } from "@/lib/api/incidents";
import { BY_SCRIPT } from "@/lib/form";

import type { ActionState } from "../action-state";
import { CASE_ID, explain } from "../explain";

const REFUSED = "The brief could not be requested.";
/** For a `429`: one of the two daily limits was reached (`SECURITY.md`), and until the next day no
 * second press helps. */
const ONLY_SO_MANY =
  `${REFUSED} A case gets only so many in one day, and so does an analyst. Tomorrow it works again.`;

/** The API answers `201` also when it could not produce a brief: a failure is a stored brief with
 * a reason (ADR-031), and the panel shows whichever of the two happened. */
async function ask(id: string): Promise<ActionState> {
  if (!CASE_ID.test(id)) return { error: "That case reference is not valid.", ok: false };
  try {
    await generateBrief(id);
  } catch (error) {
    const limited = error instanceof ApiError && error.status === 429;
    return { error: explain(error, limited ? ONLY_SO_MANY : REFUSED), ok: false };
  }
  return { error: null, ok: true };
}

/**
 * Asks for a brief, beside the forms of the page and not as one of them. A model can take minutes,
 * and until a form has its answer no link, no other form and no signing out goes through.
 *
 * The answer begins before the brief is there. If the session was renewed on the way in, the first
 * byte brings the browser its new cookies. The old ones count only once (ADR-016): with the next
 * page they were sent for, the session would be over.
 */
export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  if (!request.headers.has(BY_SCRIPT)) return new Response(null, { status: 403 });
  const answer = ask((await params).id);
  const bytes = new TextEncoder();
  const body = new ReadableStream({
    async start(controller) {
      controller.enqueue(bytes.encode(" "));
      controller.enqueue(bytes.encode(JSON.stringify(await answer)));
      controller.close();
    },
  });
  return new Response(body, {
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}
