import Checker from "@/components/Checker";

export default function Home() {
  return (
    <>
      <h1 className="text-4xl leading-tight font-bold sm:text-5xl">Is this message a scam?</h1>
      <p className="mt-3 mb-7 max-w-2xl text-lg text-muted">
        Paste an SMS or a link. An ML model, message rules and a link checker each score it, and the
        highest score decides.
      </p>
      <Checker />
    </>
  );
}
