import type { IncidentStatus } from "@/lib/api/schemas";

/** Not beside the schemas, because the browser needs this too. What reads the API's answers belongs
 * to the server, and is 116 kB that no page has to load. */
const closedStatuses: readonly IncidentStatus[] = [
  "closed_true_positive",
  "closed_false_positive",
  "closed_benign",
];

export const isClosed = (status: IncidentStatus): boolean => closedStatuses.includes(status);
