"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

export function SectionNav({ showAudit }: Readonly<{ showAudit: boolean }>) {
  const path = usePathname();
  const sections = [
    { href: "/incidents", label: "Incidents" },
    { href: "/assets", label: "Assets" },
    { href: "/known-services", label: "Known services" },
  ];
  if (showAudit) sections.push({ href: "/audit", label: "Audit" });

  return (
    <nav className="section-nav" aria-label="Sections">
      {sections.map(({ href, label }) => {
        const current = path === href;
        const within = path.startsWith(href + "/") || (href === "/incidents" && path.startsWith("/alerts/"));
        let active: "page" | "location" | undefined;
        if (current) active = "page";
        else if (within) active = "location";
        return (
          <Link key={href} href={href} aria-current={active}>
            {label}
          </Link>
        );
      })}
    </nav>
  );
}
