import type { AddressName } from "@/lib/api/schemas";
import { visible } from "@/lib/visible";

/** The most telling name of an address, which the API lists first (ADR-049). */
export function nameFinder(names: readonly AddressName[]): (address: string) => string | undefined {
  const first = new Map<string, string>();
  for (const { address, name } of names) {
    if (!first.has(address)) first.set(address, visible(name));
  }
  return (address) => first.get(address);
}
