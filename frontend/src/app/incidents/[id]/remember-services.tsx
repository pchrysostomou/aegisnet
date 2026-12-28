import type { CaseService } from "@/lib/api/schemas";
import { serviceText } from "@/lib/service-text";

/** Offered with "closed (benign)" alone: it is the one status that says something about the service
 * rather than about the rule or about an attack (ADR-048). What will be hidden is written out. */
export function RememberServices({ services }: Readonly<{ services: readonly CaseService[] }>) {
  const reported = services.filter((service) => service.known_since === null);
  if (reported.length === 0) return null;
  return (
    <div className="remember">
      <label>
        <input type="checkbox" name="remember_services" aria-describedby="remember-what" /> Expected
        from now on: open no case for this again
      </label>
      <div id="remember-what">
        <ul>
          {reported.map((service) => (
            <li key={serviceText(service)} className="mono">
              {serviceText(service)}
            </li>
          ))}
        </ul>
        <p className="control-note">
          Its alerts are still kept, the other rules still watch the device, and you can undo it
          under Known services.
        </p>
      </div>
    </div>
  );
}
