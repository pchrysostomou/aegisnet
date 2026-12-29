"use client";

import Failed from "./error";

import "./globals.css";

/** The same words for what went wrong outside a page: in the header, where "Sign out" is. */
export default function FailedOutside(props: Readonly<Parameters<typeof Failed>[0]>) {
  return (
    <html lang="en">
      <body>
        <title>AegisNet</title>
        <Failed {...props} />
      </body>
    </html>
  );
}
