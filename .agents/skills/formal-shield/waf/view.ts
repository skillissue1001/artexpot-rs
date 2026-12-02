export const title = "WafBlockSink";

export function state(s: Record<string, unknown>) {
  const lb = s.localBlocks as Record<string, number>;
  const blocked = Object.values(lb).some((v) => v > 0) ? "blocked" : "clear";
  const pd = Array.isArray(s.pendingDeletes) ? s.pendingDeletes.length : 0;
  return `${s.wafHealthy ? "healthy" : "down"}/${s.paused ? "paused" : "live"}/${blocked}/pd${pd}`;
}
