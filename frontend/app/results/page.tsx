import type { Metadata } from "next";
import TestResults from "@/components/TestResults";

export const metadata: Metadata = { title: "Test results" };
export default function Page() { return <TestResults />; }
