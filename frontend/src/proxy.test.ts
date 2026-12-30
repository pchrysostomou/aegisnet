import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { BY_SCRIPT } from "./lib/form";
import { config, proxy } from "./proxy";

const QUEUE = "http://localhost:3000/incidents";

/** Every test has a session of its own, because the renewals of the last ones are still kept. */
let session = 0;

function request(cookies: Record<string, string>, url = QUEUE): NextRequest {
  const cookie = Object.entries(cookies)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
  return new NextRequest(url, { headers: { cookie } });
}

const idle = () => request({ aegisnet_session: `spent-${session}`, theme: "dark" });

/** Something that a script of the page sends, known by its header. */
function sent(header: string, cookies: Record<string, string>, method = "POST"): NextRequest {
  const { headers } = request(cookies);
  headers.set(header, "0123456789abcdef");
  return new NextRequest(QUEUE, { method, headers });
}

/** An API that takes a refresh token once, like the real one. */
function api(status = 200) {
  let used = false;
  const answer = vi.fn(async () => {
    await Promise.resolve();
    if (status !== 200) return Response.json({}, { status });
    if (used) return Response.json({}, { status: 401 });
    used = true;
    return Response.json(
      { access_token: "new-access", token_type: "bearer", expires_in: 900 },
      { headers: { "set-cookie": "aegisnet_refresh=new-session; HttpOnly; Path=/api/v1/auth" } },
    );
  });
  vi.stubGlobal("fetch", answer);
  return answer;
}

/** What the browser is told to keep; a cookie that is taken away has no value. */
const written = (response: Awaited<ReturnType<typeof proxy>>) =>
  Object.fromEntries(response.cookies.getAll().map(({ name, value }) => [name, value]));

const RENEWED = { aegisnet_access: "new-access", aegisnet_session: "new-session" };

beforeEach(() => {
  session += 1;
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("a session whose access token has run out", () => {
  it("is renewed once for all the requests a browser sends together (T-2.4)", async () => {
    const answer = api();
    const responses = await Promise.all([idle(), idle(), idle()].map(proxy));
    for (const response of responses) {
      expect(response.status).toBe(200);
      expect(written(response)).toEqual(RENEWED);
      const onward = response.headers.get("x-middleware-request-cookie");
      expect(onward).toBe("theme=dark; aegisnet_access=new-access; aegisnet_session=new-session");
    }
    expect(answer).toHaveBeenCalledTimes(1);
  });

  it("answers a request that was still on its way, and forgets the pair soon after", async () => {
    const answer = api();
    await proxy(idle());
    vi.advanceTimersByTime(9_000);
    expect(written(await proxy(idle()))).toEqual(RENEWED);
    expect(answer).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(2_000);
    const late = await proxy(idle());
    expect(answer).toHaveBeenCalledTimes(2);
    expect(late.headers.get("location")).toContain("/login?expired=1");
  });

  it("keeps to https wherever it is reached from another machine (T-2.4)", async () => {
    api();
    const flags = async (host: string) => {
      const cookie = `aegisnet_session=spent-${session}`;
      const response = await proxy(new NextRequest(QUEUE, { headers: { cookie, host } }));
      return response.cookies.getAll().map(({ secure }) => secure === true);
    };
    expect(await flags("localhost:3000")).toEqual([false, false]);
    expect(await flags("aegisnet.example.test")).toEqual([true, true]);
  });

  it("is over when the API says so, and only then", async () => {
    api(401);
    const response = await proxy(idle());
    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe(
      "http://localhost:3000/login?expired=1&next=%2Fincidents",
    );
    expect(written(response)).toEqual({ aegisnet_access: "", aegisnet_session: "" });
  });

  it.each([429, 500, 502, 503])("survives an API that answers %i", async (status) => {
    api(status);
    const response = await proxy(idle());
    expect(response.status).toBe(503);
    expect(Number(response.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(await response.text()).toContain("You are still signed in");
    expect(written(response)).toEqual({});
  });

  it("survives an API that is not there, and is renewed as soon as it is back", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    const responses = await Promise.all([idle(), idle()].map(proxy));
    expect(responses.map((response) => response.status)).toEqual([503, 503]);
    expect(responses.map(written)).toEqual([{}, {}]);
    api();
    expect(written(await proxy(idle()))).toEqual(RENEWED);
  });
});

describe.each([
  ["a form, as Next's own script sends it,", "next-action"],
  ["the question for a brief", BY_SCRIPT],
])("%s when the session is over", (_what, header) => {
  const form = (cookies: Record<string, string>, method?: string) => sent(header, cookies, method);

  it("reaches whoever takes it in and can say so without losing the page", async () => {
    api(401);
    const nobody: Record<string, string> = {};
    for (const cookies of [nobody, { aegisnet_session: `spent-${session}` }]) {
      const response = await proxy(form(cookies));
      expect(response.status).toBe(200);
      expect(response.headers.get("location")).toBeNull();
      // A cookie that is taken away makes Next draw the page again, and that is the sign-in page.
      expect(written(response)).toEqual({});
    }
  });

  it("is a request that writes, and nothing else gets past with its header", async () => {
    const response = await proxy(form({}, "GET"));
    expect(response.headers.get("location")).toBe("http://localhost:3000/login?next=%2Fincidents");
  });

  it("is renewed or told to wait like every other request", async () => {
    api(503);
    expect((await proxy(form({ aegisnet_session: `spent-${session}` }))).status).toBe(503);
    api();
    const response = await proxy(form({ aegisnet_session: `spent-${session}` }));
    expect(written(response)).toEqual(RENEWED);
  });
});

describe("the policy on what a page may run (T-4.4)", () => {
  const POLICY = "content-security-policy";
  const signedIn = () => request({ aegisnet_access: "a", aegisnet_session: "s" });

  it("comes with every answer, and is another one each time", async () => {
    api(503);
    const answers = [
      await proxy(signedIn()),
      await proxy(request({}, "http://localhost:3000/login")),
      await proxy(request({})),
      await proxy(idle()),
    ];
    expect(answers.map(({ status }) => status)).toEqual([200, 200, 307, 503]);
    const nonces = answers.map(
      (each) => /'nonce-([\w-]{36})'/.exec(each.headers.get(POLICY) ?? "")?.[1],
    );
    expect(new Set(nonces).size).toBe(answers.length);
    expect(nonces).not.toContain(undefined);
    expect(await answers[3]?.text()).toContain(`<style nonce="${nonces[3] ?? ""}">`);
  });

  it("allows no script that somebody wrote into a page, and no other machine", async () => {
    const policy = (await proxy(signedIn())).headers.get(POLICY) ?? "";
    expect(policy).toContain("default-src 'none'");
    expect(policy).not.toMatch(/unsafe-|data:|blob:|https?:|\*/);
  });

  it("reaches the page, which is what puts the word on its scripts", async () => {
    api();
    for (const asked of [signedIn(), idle(), request({}, "http://localhost:3000/login")]) {
      // A browser may send the header as well, and that one counts for nothing.
      asked.headers.set(POLICY, "script-src 'nonce-mine'");
      const { headers } = await proxy(asked);
      expect(headers.get(`x-middleware-request-${POLICY}`)).toBe(headers.get(POLICY));
      expect(headers.get(POLICY)).not.toContain("mine");
    }
  });
});

describe("everything else", () => {
  it("does not ask the API about a session that has not run out", async () => {
    const answer = api();
    const response = await proxy(request({ aegisnet_access: "a", aegisnet_session: "s" }));
    expect(response.status).toBe(200);
    expect(answer).not.toHaveBeenCalled();
  });

  it("sends a stranger to sign in, and leaves the public pages open", async () => {
    const answer = api();
    const refused = await proxy(request({}, "http://localhost:3000/audit"));
    expect(refused.headers.get("location")).toBe("http://localhost:3000/login?next=%2Faudit");
    for (const path of ["/login", "/reset", "/api/health"]) {
      const open = await proxy(request({}, `http://localhost:3000${path}`));
      expect(open.headers.get("location"), path).toBeNull();
    }
    expect(answer).not.toHaveBeenCalled();
  });

  it("passes by here, but for what the sign-in page is drawn with", () => {
    const passes = new RegExp(`^${config.matcher[0]}$`);
    const pages = ["/", "/login", "/incidents", "/api/health", "/favicon.ico", "/icon.svgz", "/_next/statics"];
    const files = ["/icon.svg", "/_next/static/chunks/a.js"];
    expect([...pages, ...files].filter((path) => passes.test(path))).toEqual(pages);
  });
});
