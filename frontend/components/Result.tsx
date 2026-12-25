"use client";
import { useState } from "react";
import { PART_NAME, type CheckResult, type Part } from "@/lib/api";
import { LABELS, LabelIcon } from "./Verdict";
import Workflow from "./Workflow";

function summary(r: CheckResult) {
  if (r.label === "dangerous") return "This looks like a scam. Do not reply, pay or open anything in it.";
  if (r.label === "suspicious") return "This has warning signs. Check with the company or person another way first.";
  if (r.kind === "link" && r.link.label === "safe") return "This is an official site on our list.";
  return "We found no strong warning signs. That does not prove it is genuine.";
}

export default function Result({ result: r }: { result: CheckResult }) {
  const look = LABELS[r.label];
  const groups = (["rules", "link", "ml"] as Part[]).filter((p) => r[p].reasons.length > 0);
  return (
    <div className="space-y-10">
      <section className={`rounded-xl border-2 p-5 sm:p-6 ${look.wash} ${look.border}`}>
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
          <h2 className="flex items-center gap-3 text-3xl font-bold sm:text-4xl">
            <LabelIcon label={r.label} size={34} />{look.name}
          </h2>
          <p><span className="text-4xl font-bold">{r.score}</span> out of 100</p>
        </div>
        <p className="mt-2 text-lg">{summary(r)}</p>
        {r.scam_type && <p className="mt-1">Scam type: <strong>{r.scam_type}</strong></p>}
        {!r.ml.available && <p className="mt-3">The ML model is not loaded, so only the rules and link checker were used.</p>}
      </section>

      {groups.length > 0 && (
        <section>
          <h2 className="mb-3 text-2xl font-bold">Why</h2>
          <div className="divide-y divide-line rounded-xl border border-line bg-card px-5">
            {groups.map((p) => (
              <div key={p} className="grid gap-x-6 gap-y-1 py-4 sm:grid-cols-[11rem_1fr]">
                <h3 className="font-semibold">{PART_NAME[p]}
                  {p === "link" && <span className="block text-[15px] font-normal break-all text-muted">{r.link.domain}</span>}
                </h3>
                <ul className="space-y-1.5">{r[p].reasons.map((x) => <li key={x} className="break-words">{x}</li>)}</ul>
              </div>
            ))}
          </div>
        </section>
      )}

      <section>
        <h2 className="mb-5 text-2xl font-bold">How we got this score</h2>
        <Workflow result={r} />
      </section>

      <Report r={r} />
    </div>
  );
}

function Report({ r }: { r: CheckResult }) {
  const [copied, setCopied] = useState("");
  const { report } = r;

  async function copy() {
    try {
      await navigator.clipboard.writeText(r.report_text);
      setCopied("Copied");
    } catch {
      setCopied("Copying is blocked here. Download it instead.");
    }
  }
  function download() {
    const url = URL.createObjectURL(new Blob([r.report_text], { type: "text/plain;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "scamshield-report.txt" });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const button = "rounded-lg border border-wire px-4 py-1.5 font-semibold hover:border-brand";

  return (
    <section>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h2 className="mr-auto text-2xl font-bold">{r.label === "safe" ? "Details and advice" : "Threat report"}</h2>
        <span role="status" className="text-[15px] text-muted">{copied}</span>
        <button onClick={copy} className={button}>Copy report</button>
        <button onClick={download} className={button}>Download report</button>
      </div>
      <div className="divide-y divide-line rounded-xl border border-line bg-card px-5">
        <Row name="What to do"><ol className="list-decimal space-y-1.5 pl-5">
          {report.actions.map((a) => <li key={a}>{a}</li>)}</ol></Row>
        {report.links.length > 0 && <Row name="Links found">
          {report.links.map((l) => <p key={l.link} className="break-all">{l.link} <span className="text-muted">({l.label}, {l.score})</span></p>)}
        </Row>}
        {report.phones.length > 0 && <Row name="Phone numbers">{report.phones.map((p) => <p key={p}>{p}</p>)}</Row>}
        {r.label !== "safe" && report.techniques.length > 0 && <Row name="Techniques (MITRE ATT&CK)">
          {report.techniques.map((t) => <p key={t.id}><strong>{t.id}</strong> {t.name}. {t.why}.</p>)}</Row>}
        <Row name="Fingerprint (SHA-256)"><p className="text-[15px] break-all text-muted">{report.fingerprint}</p></Row>
      </div>
    </section>
  );
}

function Row({ name, children }: { name: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-x-6 gap-y-1 py-4 sm:grid-cols-[11rem_1fr]">
      <h3 className="font-semibold">{name}</h3><div className="min-w-0 space-y-1.5">{children}</div>
    </div>
  );
}
