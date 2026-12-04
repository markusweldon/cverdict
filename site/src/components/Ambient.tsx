/**
 * The ambient layer behind a hero card, as on openfix.dev: a grid that drifts slowly and a lime
 * glow that breathes. Decoration only (hidden from assistive tech); still with reduced motion.
 * The card needs position: relative, overflow: hidden and isolation: isolate.
 */
export function Ambient() {
  return (
    <div class="ambient" aria-hidden="true">
      <span class="ambient__grid" />
      <span class="ambient__glow" />
    </div>
  );
}
