"use client";

import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const AXIS = { stroke: "#71717a", fontSize: 11 };
const TIP = { contentStyle: { background: "#18181b", border: "1px solid #3f3f46", fontSize: 12 } };

function Frame({ title, children, empty }: { title: string; children: React.ReactElement; empty: boolean }) {
  return (
    <figure className="rounded-xl border border-white/10 p-4">
      <figcaption className="mb-3 text-sm font-medium">{title}</figcaption>
      {empty ? (
        <p className="py-16 text-center text-sm text-zinc-500">Not enough data yet.</p>
      ) : (
        <div className="h-56" role="img" aria-label={title}>
          <ResponsiveContainer width="100%" height="100%">
            {children}
          </ResponsiveContainer>
        </div>
      )}
    </figure>
  );
}

export function DetectionsChart({ data }: { data: { day: string; alerts: number; confirmed: number }[] }) {
  return (
    <Frame title="Alerts and confirmed detections per day" empty={data.length === 0}>
      <BarChart data={data}>
        <CartesianGrid stroke="#27272a" vertical={false} />
        <XAxis dataKey="day" tick={AXIS} />
        <YAxis tick={AXIS} allowDecimals={false} />
        <Tooltip {...TIP} />
        <Legend wrapperStyle={{ fontSize: 12 }} />
        <Bar dataKey="alerts" fill="#f59e0b" name="alerts (score ≥ threshold)" />
        <Bar dataKey="confirmed" fill="#ef4444" name="confirmed malware" />
      </BarChart>
    </Frame>
  );
}

export function PrecisionChart({ data }: { data: { week: string; precision: number; reviewed: number }[] }) {
  return (
    <Frame title="Live alert precision by week (from review labels)" empty={data.length === 0}>
      <LineChart data={data}>
        <CartesianGrid stroke="#27272a" vertical={false} />
        <XAxis dataKey="week" tick={AXIS} />
        <YAxis tick={AXIS} domain={[0, 1]} />
        <Tooltip {...TIP} />
        <Line dataKey="precision" stroke="#34d399" strokeWidth={2} dot />
      </LineChart>
    </Frame>
  );
}

export function LatencyChart({ data }: { data: { hour: string; p50: number; p90: number }[] }) {
  const rows = data.map((d) => ({ ...d, hour: d.hour.slice(5, 13) + "h" }));
  return (
    <Frame title="Ingest → score latency (seconds)" empty={rows.length === 0}>
      <LineChart data={rows}>
        <CartesianGrid stroke="#27272a" vertical={false} />
        <XAxis dataKey="hour" tick={AXIS} />
        <YAxis tick={AXIS} />
        <Tooltip {...TIP} />
        <Legend wrapperStyle={{ fontSize: 12 }} />
        <Line dataKey="p50" stroke="#60a5fa" strokeWidth={2} dot={false} />
        <Line dataKey="p90" stroke="#a78bfa" strokeWidth={2} dot={false} />
      </LineChart>
    </Frame>
  );
}
