import { formatUtc } from "@/components/timestamp";
import type { CaseService, FirstContact } from "@/lib/api/schemas";

/** `device → network, port N`: how every page writes one regular connection (ADR-048). */
export function serviceText(service: Pick<CaseService, "device" | "network" | "port">): string {
  return `${service.device} → ${service.network}, port ${String(service.port)}`;
}

/** A service as old as the records of the device itself may be older still, so both are said. */
export function firstContactText(contact: FirstContact): string {
  return (
    `First call on record: ${formatUtc(contact.at)}. ` +
    `The device itself is on record since ${formatUtc(contact.device_since)}.`
  );
}
