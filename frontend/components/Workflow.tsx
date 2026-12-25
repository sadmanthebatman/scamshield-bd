import { PART_NAME, type CheckResult, type Part } from "@/lib/api";
import { LABELS, LabelIcon } from "./Verdict";

/** The group's workflow diagram. With a result, it shows how that result was made. */
export default function Workflow({ result }: { result?: CheckResult }) {
  const live = Boolean(result);
  const winner = result?.decided_by;
  const used = (p: Part) => !result || result[p].used;

  const part = (p: Part, idle: string) => {
    const won = winner === p;
    const note = !result ? idle
      : p === "ml" && !result.ml.available ? "Not loaded"
      : !result[p].used ? (p === "link" ? "No link found" : "Not used for links")
      : won ? "Highest score"
      : p === "ml" && result.ml.score === 0 ? `Model said ${result.ml.raw_score}, below 50 counts as 0`
      : "Out of 100";
    return (
      <Node key={p} title={PART_NAME[p]} note={note} on={won} off={!used(p)}
        value={result && result[p].used ? result[p].score : undefined} />
    );
  };
  const wire = (p: Part) => (live && winner === p ? "on" : used(p) ? "idle" : "off");

  return (
    <div className="text-center">
      <div className="grid grid-cols-3">
        <Node title="Clean data" note="Trains the model" />
        <Node title={result?.kind === "link" ? "Your link" : result ? "Your message" : "Message or link"}
          note="Pasted on this website" on={live} />
      </div>
      <Wires paths={[
        { d: "M12 0V40", s: "idle" },
        { d: "M50 0V20H20V40", s: wire("ml") },
        { d: "M50 0V20H83.33V40", s: wire("link") },
        { d: "M50 0V40", s: wire("rules") },
      ]} />
      <div className="grid grid-cols-3">
        {part("ml", "Score only")}
        {part("rules", "Score, reasons, scam type")}
        {part("link", "Score and reasons")}
      </div>
      <Wires paths={[
        { d: "M16.67 0V20H38V40", s: wire("ml") },
        { d: "M83.33 0V20H62V40", s: wire("link") },
        { d: "M50 0V40", s: wire("rules") },
      ]} />
      <div className="mx-auto w-2/3 sm:w-1/2">
        <Node title="Highest score decides" value={result?.score} on={live}
          note={result ? <span className="inline-flex items-center gap-1.5">
            <LabelIcon label={result.label} size={16} />{LABELS[result.label].name}</span>
            : "Safe, suspicious or dangerous"} />
      </div>
      <Wires paths={[
        { d: "M42 0V20H25V40", s: live ? "on" : "idle" },
        { d: "M58 0V20H75V40", s: live ? "on" : "idle" },
      ]} />
      <div className="grid grid-cols-2">
        <Node title="Result page" note="Label and reasons" on={live} />
        <Node title="Dashboard" on={live}
          note={!result ? "Counts scam types" : result.scam_type ? `Counted as ${result.scam_type}`
            : "Counted as safe"} />
      </div>
    </div>
  );
}

function Node({ title, note, value, on, off }: {
  title: string; note: React.ReactNode; value?: number; on?: boolean; off?: boolean;
}) {
  return (
    <div className="px-1 sm:px-2">
      <div className={`flex h-full flex-col justify-center rounded-lg border px-1.5 py-2.5 sm:px-3
        ${on ? "border-brand bg-card ring-1 ring-brand" : off ? "border-dashed border-wire" : "border-line bg-card"}`}>
        <p className={`text-[15px] leading-snug font-semibold sm:text-[17px] ${off ? "text-muted" : ""}`}>{title}</p>
        {value !== undefined && <p className="text-3xl leading-tight font-bold">{value}</p>}
        <div className="text-sm leading-snug text-muted">{note}</div>
      </div>
    </div>
  );
}

type Wire = { d: string; s: "on" | "idle" | "off" };

function Wires({ paths }: { paths: Wire[] }) {
  // Highlighted wires are drawn last, so they stay on top.
  const sorted = [...paths].sort((a, b) => Number(a.s === "on") - Number(b.s === "on"));
  return (
    <svg viewBox="0 0 100 40" preserveAspectRatio="none" className="block h-9 w-full" aria-hidden="true">
      {sorted.map(({ d, s }) => (
        <path key={d} d={d} fill="none" vectorEffect="non-scaling-stroke"
          stroke={s === "on" ? "var(--brand)" : "var(--wire)"} strokeWidth={s === "on" ? 3 : 1.5}
          strokeDasharray={s === "off" ? "3 4" : undefined} />
      ))}
    </svg>
  );
}
