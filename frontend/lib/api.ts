export type Label = "safe" | "suspicious" | "dangerous";
export type Part = "ml" | "rules" | "link";

export type CheckResult = {
  kind: "message" | "link";
  score: number;
  label: Label;
  scam_type: string | null;
  decided_by: Part | "none";
  ml: { available: boolean; used: boolean; raw_score: number | null; score: number; reasons: string[] };
  rules: { used: boolean; score: number; reasons: string[] };
  link: {
    used: boolean; score: number; label: string | null; domain: string | null;
    count: number; reasons: string[];
  };
  report: {
    created: string;
    fingerprint: string;
    links: { link: string; domain: string; score: number; label: string; reasons: string[] }[];
    phones: string[];
    techniques: { id: string; name: string; why: string }[];
    actions: string[];
  };
  report_text: string;
};

export type Stats = {
  days: number; total: number; flagged: number; demo: number; temporary: boolean;
  kinds: { message: number; link: number };
  labels: Record<Label, number>;
  scam_types: { type: string; count: number }[];
  decided_by: Record<Part, number>;
  timeline: ({ date: string } & Record<Label, number>)[];
};

export type Measure = {
  caught: number; false_alarms: number;
  recall: number | null; precision: number | null; false_alarm_rate: number | null;
};
export type Results = {
  sources: {
    key: string; name: string; scams: number; safe: number;
    methods: Record<Part | "ml_rules" | "combined", Measure>;
  }[];
};

export const PART_NAME: Record<Part, string> = {
  ml: "ML model", rules: "Message rules", link: "Link checker",
};

const OFFLINE = "The checker is not answering. Make sure the backend is running, then try again.";

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new Error(OFFLINE);
  }
  if (!response.ok) throw new Error(response.status === 422
    ? "That text could not be checked. Use between 1 and 5,000 characters." : OFFLINE);
  return response.json();
}
