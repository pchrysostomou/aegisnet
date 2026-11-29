import { isIP } from "node:net";

import type { Alert } from "@/lib/api/schemas";

/** D-004 stores the address followed by the port, including for IPv6. */
export function beaconEndpoint(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const separator = value.lastIndexOf(":");
  if (separator < 1) return undefined;
  const port = value.slice(separator + 1);
  if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) return undefined;
  const raw = value.slice(0, separator);
  const address = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  const family = isIP(address);
  if (family === 6) return `[${address}]:${Number(port)}`;
  if (family === 4 && raw === address) return `${address}:${Number(port)}`;
  return undefined;
}

export interface CaseAlertGroup {
  alerts: Alert[];
  primaryDestination?: string;
}

/** Preserve the case's alert order. Only a saved primary endpoint can establish a repeat. */
export function groupCaseAlerts(alerts: readonly Alert[]): CaseAlertGroup[] {
  const groups: CaseAlertGroup[] = [];
  const byPair = new Map<string, CaseAlertGroup>();
  for (const alert of alerts) {
    const destination = alert.rule_id === "D-004" ? beaconEndpoint(alert.evidence.destination) : undefined;
    if (!destination || alert.entity_type !== "src_ip" || !isIP(alert.entity_value)) {
      groups.push({ alerts: [alert] });
      continue;
    }
    const key = `${alert.entity_value}/${destination}`;
    const existing = byPair.get(key);
    if (existing) {
      existing.alerts.push(alert);
    } else {
      const group = { alerts: [alert], primaryDestination: destination };
      byPair.set(key, group);
      groups.push(group);
    }
  }
  return groups;
}
