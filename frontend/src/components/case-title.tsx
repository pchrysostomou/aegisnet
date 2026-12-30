import { NetworkText } from "./network-text";

/** The name of a machine: a word with a hyphen or a dot in it. */
const NAME = /(\S*(?:-|\.[a-z])\S*)/i;

/** A case's title, with the name of the machine in one piece. A browser may end a line behind any
 * hyphen, and `ws-` at the end of one names no machine. Only a name that is longer than the line
 * goes on in the next one, behind one of its dots. */
export function CaseTitle({ title }: Readonly<{ title: string }>) {
  return title.split(NAME).map((part, index) => {
    const text = <NetworkText key={index} text={part} />;
    return NAME.test(part) ? (
      <span key={index} className="one-piece">
        {text}
      </span>
    ) : (
      text
    );
  });
}
