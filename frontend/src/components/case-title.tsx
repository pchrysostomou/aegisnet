import { visible } from "@/lib/visible";

const WITH_HYPHEN = /(\S*-\S*)/;

/** A case's title, with the name of the machine in one piece. A browser may end a line behind any
 * hyphen, and `ws-` at the end of one names no machine. */
export function CaseTitle({ title }: Readonly<{ title: string }>) {
  return visible(title)
    .split(WITH_HYPHEN)
    .map((part) =>
      WITH_HYPHEN.test(part) ? (
        <span key={part} className="one-piece">
          {part}
        </span>
      ) : (
        part
      ),
    );
}
