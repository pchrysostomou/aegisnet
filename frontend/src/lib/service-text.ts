import type { CaseService } from "@/lib/api/schemas";

/** `device → network, port N`: how every page writes one regular connection (ADR-048). */
export function serviceText(service: Pick<CaseService, "device" | "network" | "port">): string {
  return `${service.device} → ${service.network}, port ${String(service.port)}`;
}
