"use client";
import { type Results } from "@/lib/api";
import { useApi } from "@/lib/useApi";

const METHODS = [["ml", "ML model"], ["rules", "Message rules"], ["link", "Link checker"], ["combined", "Highest score"]] as const;
const show = (n: number | null) => (n === null ? "n/a" : `${n.toFixed(1)}%`);

export default function TestResults() {
  const { data, error } = useApi<Results>("/api/results");
  return (
    <>
      <h1 className="text-4xl font-bold">Test results</h1>
      <p className="mt-3 mb-8 max-w-2xl text-lg text-muted">
        Measured on messages the model never trained on. A message counts as caught when it scores 30 or more.
      </p>
      {error && <p role="alert" className="rounded-xl border border-line bg-card p-5">{error}</p>}
      {!data && !error && <p className="text-muted">Loading the results…</p>}
      {data && <div className="space-y-10">
        <section>
          <h2 className="mb-3 text-2xl font-bold">All three parts together</h2>
          <div className="overflow-x-auto rounded-xl border border-line bg-card">
            <table className="w-full min-w-[40rem] text-left tabular-nums">
              <thead className="border-b border-line text-[15px] text-muted"><tr>
                {["Test messages", "Scams caught", "Recall", "Precision", "False alarms", "False alarm rate"].map((h, i) =>
                  <th key={h} scope="col" className={`px-4 py-3 font-semibold ${i ? "text-right" : ""}`}>{h}</th>)}
              </tr></thead>
              <tbody className="divide-y divide-line">
                {data.sources.map((s) => { const m = s.methods.combined; return (
                  <tr key={s.key}>
                    <th scope="row" className="px-4 py-3 font-semibold">{s.name}</th>
                    <td className="px-4 py-3 text-right">{s.scams ? `${m.caught.toLocaleString("en")} of ${s.scams.toLocaleString("en")}` : "No scams in set"}</td>
                    <td className="px-4 py-3 text-right">{show(m.recall)}</td>
                    <td className="px-4 py-3 text-right">{show(m.precision)}</td>
                    <td className="px-4 py-3 text-right">{m.false_alarms} of {s.safe}</td>
                    <td className="px-4 py-3 text-right">{show(m.false_alarm_rate)}</td>
                  </tr>); })}
              </tbody>
            </table>
          </div>
        </section>

        <section>
          <h2 className="text-2xl font-bold">What each part adds</h2>
          <p className="mb-4 text-muted">Share of scams caught by each part alone, and by the highest score of the three.</p>
          <div className="grid gap-4 md:grid-cols-2">
            {data.sources.filter((s) => s.scams).map((s) => (
              <div key={s.key} className="rounded-xl border border-line bg-card p-5">
                <h3 className="mb-3 font-bold">{s.name} <span className="font-normal text-muted">({s.scams.toLocaleString("en")} scams)</span></h3>
                <ul className="space-y-2">{METHODS.map(([key, name]) => { const m = s.methods[key]; return (
                  <li key={key} title={`${name}: ${m.caught} of ${s.scams} caught, ${m.false_alarms} of ${s.safe} false alarms`}
                    className="grid grid-cols-[7.5rem_1fr] items-center gap-3">
                    <span className={key === "combined" ? "font-semibold" : ""}>{name}</span>
                    <span className="flex items-center gap-2 border-l border-wire">
                      <span className={`h-4 shrink-0 rounded-r ${key === "combined" ? "bg-series" : "bg-series-quiet"}`} style={{ width: `calc((100% - 4.5rem) * ${(m.recall ?? 0) / 100})` }} />
                      <span className="tabular-nums">{show(m.recall)}</span>
                    </span>
                  </li>); })}</ul>
              </div>
            ))}
          </div>
        </section>

        <section className="max-w-3xl">
          <h2 className="mb-3 text-2xl font-bold">How to read these numbers</h2>
          <ul className="list-disc space-y-2 pl-5">
            <li>There is no single accuracy figure, because everyday SMS are all safe and Telegram posts are mostly scams. One number would hide that.</li>
            <li>The link checker&apos;s rules were adjusted using BangalaBarta, so that row looks better than real use would.</li>
            <li>Our own messages are a small set. With 25 scams, one message changes the recall by 4 points.</li>
            <li>We did not train on Telegram posts, because that made the model mark friendly chat as scam.</li>
          </ul>
        </section>
      </div>}
    </>
  );
}
