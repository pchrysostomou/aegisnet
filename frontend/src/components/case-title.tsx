import { visible } from "@/lib/visible";

const RULE = /(D-\d{3},?)/;

/** A case's title, with the number of each rule in one piece. A browser may end a line behind any
 * hyphen, and a line that ends in `D-` names no rule. */
export function CaseTitle({ title }: Readonly<{ title: string }>) {
  return visible(title)
    .split(RULE)
    .map((part) =>
      RULE.test(part) ? (
        <span key={part} className="whole">
          {part}
        </span>
      ) : (
        part
      ),
    );
}
