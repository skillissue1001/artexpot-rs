export const title = "ShieldTrustAndNonce";

export function state(s: Record<string, unknown>) {
  const lb = s.localBlocks as Record<string, number>;
  const mc = s.mintedCanary as Record<string, boolean>;
  const en = s.edgeNonces as Record<string, number>;
  const mode = String(s.mode);
  const blocked = Object.values(lb).some((v) => v > 0) ? "blocked" : "clear";
  const canary = Object.values(mc).some(Boolean) ? "minted" : "unminted";
  const edge = Object.values(en).some((v) => v > 0) ? "edge-seen" : "edge-empty";
  return `${mode}/${blocked}/${canary}/${edge}`;
}
