import Link from "next/link";

import { signOut } from "@/app/login/actions";
import { currentUserOrNull } from "@/lib/session";
import { Restored } from "./restored";
import { SectionNav } from "./section-nav";

export async function Masthead() {
  const user = await currentUserOrNull();
  return (
    <header className="masthead">
      <div className="masthead-inner">
        <h1 className="wordmark"><span className="brand-mark" aria-hidden="true" />AegisNet</h1>
        {user && (
          <>
            <SectionNav showAudit={user.role === "admin"} />
            <div className="account">
              {/* Named by the words that stand there, because somebody who speaks to the browser
                  says what they see. */}
              <Link
                href="/account"
                className="identity"
                aria-label={`${user.display_name} ${user.role}, your account`}
              >
                <strong>{user.display_name}</strong> <span>{user.role}</span>
              </Link>
              <form action={signOut}><button type="submit" className="sign-out">Sign out</button></form>
            </div>
          </>
        )}
      </div>
      <Restored reader={user?.id ?? null} />
    </header>
  );
}
