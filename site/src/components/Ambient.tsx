/**
 * The ambient layer, as on openfix.dev: a grid that drifts slowly and a lime glow that breathes.
 * `page` is the backdrop behind the top of the front-door pages (app.tsx); without it, the layer
 * fills its card (which needs position: relative, overflow: hidden and isolation: isolate).
 * Decoration only, hidden from assistive tech; still with reduced motion.
 */
export function Ambient({ page }: { page?: boolean }) {
  return (
    <div class={`ambient${page ? ' ambient--page' : ''}`} aria-hidden="true">
      <span class="ambient__grid" />
      <span class="ambient__glow" />
    </div>
  );
}
