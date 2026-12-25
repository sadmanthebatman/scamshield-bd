import type { Label } from "@/lib/api";

export const LABELS: Record<Label, { name: string; dot: string; wash: string; border: string }> = {
  safe: { name: "Safe", dot: "bg-good", wash: "bg-good-wash", border: "border-good" },
  suspicious: { name: "Suspicious", dot: "bg-warn", wash: "bg-warn-wash", border: "border-warn" },
  dangerous: { name: "Dangerous", dot: "bg-bad", wash: "bg-bad-wash", border: "border-bad" },
};

/** Each label has its own shape too, so it never depends on colour alone. */
export function LabelIcon({ label, size = 20 }: { label: Label; size?: number }) {
  const color = { safe: "var(--good)", suspicious: "var(--warn)", dangerous: "var(--bad)" }[label];
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" aria-hidden="true" className="shrink-0">
      {label === "safe" && <><circle cx="10" cy="10" r="9" fill={color} />
        <path d="M6 10.3l2.8 2.7L14 7.5" stroke="#fff" strokeWidth="2" fill="none" /></>}
      {label === "suspicious" && <><path d="M10 1.5L19 18H1z" fill={color} />
        <path d="M10 7.5v5M10 14.2v1.8" stroke="#0b0b0b" strokeWidth="2" /></>}
      {label === "dangerous" && <><path d="M6.2 1h7.6L19 6.2v7.6L13.8 19H6.2L1 13.8V6.2z" fill={color} />
        <path d="M6.8 6.8l6.4 6.4M13.2 6.8l-6.4 6.4" stroke="#fff" strokeWidth="2" /></>}
    </svg>
  );
}
