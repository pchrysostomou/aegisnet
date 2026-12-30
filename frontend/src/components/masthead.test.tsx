import { renderToStaticMarkup } from "react-dom/server";
import { expect, it, vi } from "vitest";

import { Masthead } from "./masthead";

vi.mock("@/app/login/actions", () => ({ signOut: vi.fn() }));
vi.mock("@/lib/session", () => ({
  currentUserOrNull: () => Promise.resolve({ display_name: "Maria P.", role: "analyst" }),
}));
vi.mock("next/navigation", () => ({ usePathname: () => "/incidents", useRouter: () => ({}) }));

it("calls the link to the account by the words that stand on it", async () => {
  const html = renderToStaticMarkup(await Masthead());
  const [, name, content] = /<a [^>]*aria-label="([^"]*)"[^>]*href="\/account"[^>]*>(.*?)<\/a>/.exec(html)!;
  const onScreen = content.replace(/<[^>]*>/g, "");
  expect(onScreen).toBe("Maria P. analyst");
  expect(name).toBe(`${onScreen}, your account`);
});
