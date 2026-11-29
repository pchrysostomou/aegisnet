import { signOut } from "@/app/login/actions";
import { currentUserOrNull } from "@/lib/session";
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
              <span className="identity">
                <strong>{user.display_name}</strong><span>{user.role}</span>
              </span>
              <form action={signOut}><button type="submit" className="sign-out">Sign out</button></form>
            </div>
          </>
        )}
      </div>
    </header>
  );
}
