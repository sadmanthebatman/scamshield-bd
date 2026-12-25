"use client";
import Link from "next/link";
import { useState } from "react";
import { PART_NAME, type Label, type Part, type Stats } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { LABELS, LabelIcon } from "./Verdict";

const RANGES = [[7, "7 days"], [30, "30 days"], [90, "90 days"], [0, "All time"]] as const;
const ORDER: Label[] = ["safe", "suspicious", "dangerous"];
const percent = (a: number, b: number) => (b ? Math.round((100 * a) / b) : 0);

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const { data, error, loading } = useApi<Stats>(`/api/stats?days=${days}`);
  return (
    <>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <h1 className="text-4xl font-bold">Dashboard</h1>
        <div role="group" aria-label="Time range" className="flex rounded-lg border border-line bg-card p-1">
          {RANGES.map(([value, name]) => (
            <button key={value} aria-pressed={days === value} onClick={() => setDays(value)}
              className={`rounded-md px-3 py-1 text-[15px] ${days === value ? "bg-brand font-semibold text-on-brand" : "hover:text-brand"}`}>
              {name}</button>
          ))}
        </div>
      </div>
      {error && <p role="alert" className="rounded-xl border border-line bg-card p-5">{error}</p>}
      {!data && !error && <p className="text-muted">Loading the counts…</p>}
      {data && <div className={loading ? "opacity-60" : ""}><Content s={data} /></div>}
    </>
  );
}

function Content({ s }: { s: Stats }) {
  if (!s.total) return (
    <div className="rounded-xl border border-line bg-card p-8 text-center">
      <p className="text-xl font-semibold">No checks in this period</p>
      <p className="mt-1 text-muted">Every message or link you check is counted here.</p>
      <Link href="/" className="mt-4 inline-block rounded-lg bg-brand px-5 py-2 font-semibold text-on-brand">Check a message</Link>
    </div>
  );
  return (
    <div className="space-y-6">
      {(s.demo > 0 || s.temporary) && (
        <p className="rounded-lg border border-line bg-card px-4 py-3 text-[15px]">
          {s.demo > 0 && <><strong>{s.demo} of {s.total} checks are demo data</strong>, made from the team&apos;s own
            messages. Their scores are real but their dates are invented. </>}
          {s.temporary && "On this hosted demo, new checks are kept only for a short time."}
        </p>
      )}
      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-4">
        <Tile name="Checks" value={s.total} note={`${s.kinds.message} messages, ${s.kinds.link} links`} />
        {ORDER.map((l) => <Tile key={l} name={LABELS[l].name} icon={l} value={s.labels[l]}
          note={`${percent(s.labels[l], s.total)}% of checks`} />)}
      </dl>

      <Card title="Common scam types" note={`${s.flagged} checks scored 30 or more`}>
        {s.flagged ? <Bars rows={s.scam_types.map((t) => [t.type, t.count])} />
          : <p className="text-muted">Nothing suspicious in this period.</p>}
      </Card>
      <Card title="Checks over time" note="Bangladesh time"><Timeline s={s} /></Card>
      <Card title="Which part decided" note="The part with the highest score, for checks that scored 30 or more">
        <Bars rows={(["rules", "ml", "link"] as Part[]).map((p) => [PART_NAME[p], s.decided_by[p]])} />
      </Card>
    </div>
  );
}

function Tile({ name, value, note, icon }: { name: string; value: number; note: string; icon?: Label }) {
  return (
    <div className="bg-card p-4 sm:p-5">
      <dt className="flex items-center gap-2 text-muted">{icon && <LabelIcon label={icon} size={16} />}{name}</dt>
      <dd><span className="block text-4xl font-bold">{value.toLocaleString("en")}</span>
        <span className="text-[15px] text-muted">{note}</span></dd>
    </div>
  );
}

function Card({ title, note, children }: { title: string; note: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-card p-4 sm:p-6">
      <h2 className="text-xl font-bold">{title}</h2>
      <p className="mb-4 text-[15px] text-muted">{note}</p>
      {children}
    </section>
  );
}

function Bars({ rows }: { rows: [string, number][] }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  const total = rows.reduce((sum, r) => sum + r[1], 0);
  return (
    <ul className="space-y-2">
      {rows.map(([name, count]) => (
        <li key={name} title={`${name}: ${count} (${percent(count, total)}%)`}
          className="grid grid-cols-[8.5rem_1fr] items-center gap-3 rounded hover:bg-page sm:grid-cols-[13rem_1fr]">
          <span className="leading-tight">{name}</span>
          <span className="flex items-center gap-2 border-l border-wire py-0.5">
            {count > 0 && <span className="h-5 shrink-0 rounded-r bg-series" style={{ width: `calc((100% - 3.5rem) * ${count / max})` }} />}
            <span className="font-semibold tabular-nums">{count}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

const showDate = (iso: string) =>
  new Date(iso + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

function Timeline({ s }: { s: Stats }) {
  const [active, setActive] = useState<number>();
  // Long periods are added up so that the columns stay wide enough to read.
  const size = Math.max(1, Math.ceil(s.timeline.length / 45));
  const bins = [];
  for (let i = 0; i < s.timeline.length; i += size) {
    const part = s.timeline.slice(i, i + size);
    const sum = (l: Label) => part.reduce((n, d) => n + d[l], 0);
    const [from, to] = [showDate(part[0].date), showDate(part[part.length - 1].date)];
    bins.push({ name: from === to ? from : `${from} to ${to}`, from, safe: sum("safe"), suspicious: sum("suspicious"), dangerous: sum("dangerous") });
  }
  const top = Math.max(...bins.map((b) => b.safe + b.suspicious + b.dangerous));
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 5000].find((n) => top / n <= 4) ?? Math.ceil(top / 4);
  const max = Math.max(1, Math.ceil(top / step)) * step;
  const ticks = Array.from({ length: max / step + 1 }, (_, i) => i * step);
  const bin = active === undefined ? undefined : bins[active];

  return (
    <>
      <div className="mb-3 flex min-h-12 flex-wrap items-center gap-x-5 text-[15px] sm:min-h-6">
        <span className="font-semibold">{bin ? bin.name : "Whole period"}</span>
        {ORDER.map((l) => <span key={l} className="flex items-center gap-1.5">
          <LabelIcon label={l} size={14} />{LABELS[l].name} {(bin ?? s.labels)[l]}</span>)}
      </div>
      <div className="flex h-48" onMouseLeave={() => setActive(undefined)}>
        <div className="relative w-8 text-sm text-muted tabular-nums" aria-hidden="true">
          {ticks.map((t) => <span key={t} className="absolute right-2 translate-y-1/2 leading-none" style={{ bottom: `${(100 * t) / max}%` }}>{t}</span>)}
        </div>
        <div className="relative flex flex-1">
          {ticks.map((t) => <span key={t} className={`absolute inset-x-0 border-t ${t ? "border-line" : "border-wire"}`} style={{ bottom: `${(100 * t) / max}%` }} />)}
          {bins.map((b, i) => (
            <button key={b.from + i} onMouseEnter={() => setActive(i)} onFocus={() => setActive(i)} onClick={() => setActive(i)}
              onBlur={() => setActive(undefined)}
              aria-label={`${b.name}: ${b.safe} safe, ${b.suspicious} suspicious, ${b.dangerous} dangerous`}
              className={`relative flex h-full flex-1 flex-col-reverse items-center gap-[2px] px-px ${active === i ? "bg-ink/5" : ""}`}>
              {ORDER.filter((l) => b[l]).map((l, n, all) => (
                <span key={l} className={`w-full max-w-6 ${LABELS[l].dot} ${n === all.length - 1 ? "rounded-t" : ""}`}
                  style={{ height: `calc(${(100 * b[l]) / max}% - ${n ? 2 : 0}px)` }} />
              ))}
            </button>
          ))}
        </div>
      </div>
      <div className="mt-1.5 flex justify-between pl-8 text-sm text-muted">
        <span>{bins[0].from}</span>{bins.length > 1 && <span>{showDate(s.timeline[s.timeline.length - 1].date)}</span>}
      </div>
    </>
  );
}
