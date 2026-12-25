import type { Metadata } from "next";
import { Anek_Bangla } from "next/font/google";
import Nav from "@/components/Nav";
import "./globals.css";

// One typeface drawn for both Bangla and Latin letters.
const anek = Anek_Bangla({ variable: "--font-anek", subsets: ["latin", "bengali"] });

export const metadata: Metadata = {
  title: { default: "ScamShield BD", template: "%s | ScamShield BD" },
  description: "Check a Bangla, English or Banglish SMS or link for signs of a scam.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${anek.variable} antialiased`}>
      <body className="flex min-h-dvh flex-col text-[17px] leading-relaxed">
        <Nav />
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6 sm:py-12">{children}</main>
        <footer className="border-t border-line">
          <p className="mx-auto max-w-5xl px-4 py-6 text-[15px] text-muted sm:px-6">
            CSE496 course project. Data: BangalaBarta (CC BY-NC-SA 4.0), Financial scams detection
            dataset and BTTC (CC BY 4.0).
          </p>
        </footer>
      </body>
    </html>
  );
}
