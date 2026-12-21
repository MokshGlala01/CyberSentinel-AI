export default function DashboardLoading() {
  return (
    <div className="space-y-4" role="status" aria-label="Loading dashboard module">
      <div className="bg-secondary/50 h-8 w-64 animate-pulse rounded-md" />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[1, 2, 3, 4].map((slot) => (
          <div
            key={slot}
            className="bg-secondary/40 h-24 animate-pulse rounded-xl border border-white/5"
          />
        ))}
      </div>
      <div className="bg-secondary/40 h-64 animate-pulse rounded-xl border border-white/5" />
    </div>
  );
}
