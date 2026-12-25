"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";

const PAGES = [["/", "Check"], ["/dashboard", "Dashboard"], ["/results", "Test results"]];

export default function Nav() {
  const path = usePathname();
  return (
    <header className="border-b border-line bg-card">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-x-6 px-4 sm:px-6">
        <Link href="/" className="py-3 text-xl font-bold text-brand">ScamShield BD</Link>
        <nav className="-mx-2 flex">
          {PAGES.map(([href, name]) => (
            <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
              className={`border-b-2 px-2 py-3 sm:px-3 ${path === href
                ? "border-brand font-semibold" : "border-transparent text-muted hover:text-ink"}`}>
              {name}
            </Link>
          ))}
        </nav>
      </div>
    </header>
  );
}
