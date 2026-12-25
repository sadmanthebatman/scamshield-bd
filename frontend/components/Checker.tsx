"use client";
import { useRef, useState } from "react";
import { api, type CheckResult } from "@/lib/api";
import Result from "./Result";
import Workflow from "./Workflow";

const EXAMPLES = [
  ["Bangla scam", "প্রিয় গ্রাহক, আপনার বিকাশ একাউন্ট বন্ধ করা হয়েছে। চালু করতে পিন নম্বরটি দিন: http://bkash-verify.xyz"],
  ["Banglish scam", "Apni lottery te 5 lakh taka jitechen, ekhoni call din 01XXXXXXXXX"],
  ["Real OTP message", "Your bKash verification code is 482913. Do not share your OTP or PIN with anyone."],
  ["Fake link", "https://nagad.com.bd.login-secure.top/pin"],
  ["Official link", "https://www.bkash.com"],
];

export default function Checker() {
  const [text, setText] = useState("");
  const [result, setResult] = useState<CheckResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const output = useRef<HTMLDivElement>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!text.trim()) return setError("Paste a message or a link first.");
    setBusy(true);
    setError("");
    try {
      setResult(await api<CheckResult>("/api/check", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }),
      }));
      requestAnimationFrame(() => output.current?.focus());
    } catch (e) {
      setResult(undefined);
      setError((e as Error).message);
    }
    setBusy(false);
  }

  return (
    <>
      <form onSubmit={submit} className="rounded-xl border border-line bg-card p-4 sm:p-6">
        <label htmlFor="text" className="font-semibold">SMS or link</label>
        <textarea id="text" value={text} maxLength={5000} rows={5} spellCheck={false}
          onChange={(e) => { setText(e.target.value); setResult(undefined); setError(""); }}
          placeholder="Paste it here in Bangla, English or Banglish"
          aria-describedby="privacy" aria-invalid={Boolean(error)}
          className="mt-2 block w-full resize-y rounded-lg border border-wire bg-page p-3 text-lg placeholder:text-muted" />
        {error && <p role="alert" className="mt-2 font-semibold">{error}</p>}
        <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-3">
          <button disabled={busy}
            className="rounded-lg bg-brand px-6 py-2.5 text-lg font-semibold text-on-brand hover:opacity-90 disabled:opacity-60">
            {busy ? "Checking…" : "Check"}
          </button>
          <p id="privacy" className="flex-1 basis-64 text-[15px] text-muted">
            We never open the link and never save your message. Only the scores and scam type are kept.
          </p>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-line pt-4">
          <span className="mr-1 text-[15px] text-muted">Try an example:</span>
          {EXAMPLES.map(([name, value]) => (
            <button key={name} type="button"
              onClick={() => { setText(value); setResult(undefined); setError(""); }}
              className="rounded-md border border-line px-2.5 py-1 text-[15px] hover:border-brand">{name}</button>
          ))}
        </div>
      </form>

      <div ref={output} tabIndex={-1} className="mt-8 scroll-mt-4 outline-none">
        {result ? <Result result={result} /> : (
          <section>
            <h2 className="mb-5 text-2xl font-bold">How a check works</h2>
            <Workflow />
          </section>
        )}
      </div>
    </>
  );
}
