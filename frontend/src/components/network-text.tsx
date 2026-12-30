import { Fragment } from "react";

import { visible } from "@/lib/visible";

/** Up to where a line may end: behind `=`, behind a dot of a name and behind an address, in front of
 * its port or the length of a network. Not behind a dot of an address, because `10.10.0.` is no
 * address of anything. */
const PIECE = /.+?(?:=|\.(?=[a-z])|\.\d+(?=:\d)|(?=\/\d)|$)/gis;

/** Names and addresses in a narrow column. Without places of its own a browser ends the line where
 * the column does, and `ws-42.lab.ex` or `10.10.0.4` is then read as something that it is not. The
 * places are hidden from a screen reader, which would read the parts of a name as words apart. */
export function NetworkText({ text }: Readonly<{ text: string }>) {
  return Array.from(visible(text).matchAll(PIECE), ({ 0: piece, index }) => (
    <Fragment key={index}>
      {index > 0 ? <wbr aria-hidden="true" /> : null}
      {piece}
    </Fragment>
  ));
}
