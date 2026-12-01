/**
 * The window's CVEs as particles falling through a funnel: at each step most drop away and the rest
 * take the next tier's colour, until a few red ones reach the bottom. Illustrative, not to scale
 * (the survivors per step are the square root of the real share, or almost none would be seen):
 * the figures beside it are the real ones. Runs only while on screen; with reduced motion it draws
 * one still frame.
 */
import { useEffect, useRef } from 'preact/hooks';
import { prefersReducedMotion, useWidth } from '../hooks';
import type { FunnelStep } from '../triage';

const H = 220;
/** Height of each step's line, then of the floor, as a share of the canvas. */
const LEVELS = [0.04, 0.3, 0.55, 0.78, 0.96];
/** Half-width of the funnel at each of those, as a share of half the canvas. */
const WIDTHS = [0.96, 0.62, 0.38, 0.2, 0.11];
const FLOOR = LEVELS.length - 1;
const COLOURS = ['--faint', '--watch', '--likely', '--exploited'];
const SPAWN_PER_S = 110;

interface Particle {
  u: number;
  y: number;
  v: number;
  stage: number;
  dying: number;
}

export function FunnelFlow({ steps }: { steps: readonly FunnelStep[] }) {
  const [wrap, W] = useWidth<HTMLDivElement>();
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const el = canvas.current;
    const box = wrap.current;
    if (!el || !box || W <= 0) return;
    const ctx = el.getContext('2d');
    if (!ctx) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    el.width = Math.round(W * dpr);
    el.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(box);
    const colour = COLOURS.map((c) => css.getPropertyValue(c).trim() || '#888');
    const line = css.getPropertyValue('--border').trim() || 'rgba(128,128,128,0.3)';
    const survive = steps.slice(1).map((s, i) => Math.sqrt(s.n / Math.max(1, steps[i].n)));
    const levelY = LEVELS.map((f) => f * H);
    const cx = W / 2;
    const half = (y: number) => {
      for (let i = 0; i < levelY.length - 1; i++) {
        if (y <= levelY[i + 1]) {
          const t = (y - levelY[i]) / (levelY[i + 1] - levelY[i]);
          return (W / 2) * (WIDTHS[i] + (WIDTHS[i + 1] - WIDTHS[i]) * Math.max(0, t));
        }
      }
      return (W / 2) * WIDTHS[WIDTHS.length - 1];
    };
    let parts: Particle[] = [];
    let pulses: { x: number; age: number }[] = [];
    let carry = 0;
    const step = (dt: number) => {
      carry += SPAWN_PER_S * dt;
      while (carry >= 1) {
        carry -= 1;
        parts.push({ u: Math.random() * 2 - 1, y: levelY[0], v: 55 + Math.random() * 35, stage: 0, dying: 0 });
      }
      for (const p of parts) {
        if (p.dying > 0) {
          p.dying += dt;
          p.u *= 1 + dt * 1.6;
          p.y += p.v * dt * 0.35;
          continue;
        }
        p.y += p.v * dt;
        const next = p.stage + 1;
        if (p.y < levelY[next]) continue;
        if (next === FLOOR) {
          // An exploited one lands: a ring on the floor.
          pulses.push({ x: cx + p.u * half(p.y), age: 0 });
          p.dying = 99;
        } else if (Math.random() < survive[p.stage]) {
          p.stage = next;
        } else {
          p.dying = 0.001;
        }
      }
      parts = parts.filter((p) => p.dying < 0.7);
      for (const q of pulses) q.age += dt;
      pulses = pulses.filter((q) => q.age < 0.9);
    };
    const draw = () => {
      ctx.clearRect(0, 0, W, H);
      // The funnel: its two edges, and a dashed line at each step.
      ctx.strokeStyle = line;
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      for (const side of [-1, 1]) {
        ctx.beginPath();
        levelY.forEach((y, i) => ctx[i ? 'lineTo' : 'moveTo'](cx + side * (W / 2) * WIDTHS[i], y));
        ctx.stroke();
      }
      ctx.setLineDash([2, 4]);
      levelY.slice(0, FLOOR).forEach((y, i) => {
        ctx.beginPath();
        ctx.moveTo(cx - (W / 2) * WIDTHS[i], y);
        ctx.lineTo(cx + (W / 2) * WIDTHS[i], y);
        ctx.stroke();
      });
      ctx.setLineDash([]);
      for (const p of parts) {
        const x = cx + p.u * half(Math.min(p.y, levelY[FLOOR]));
        const a = p.dying > 0 ? Math.max(0, 1 - p.dying / 0.7) * 0.6 : 0.9;
        ctx.globalAlpha = a;
        ctx.strokeStyle = colour[p.stage];
        ctx.lineWidth = p.stage === 3 ? 2.2 : 1.4;
        ctx.beginPath();
        ctx.moveTo(x, p.y - Math.min(10, p.v * 0.08));
        ctx.lineTo(x, p.y);
        ctx.stroke();
      }
      for (const q of pulses) {
        const k = q.age / 0.9;
        ctx.globalAlpha = (1 - k) * 0.8;
        ctx.strokeStyle = colour[3];
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(q.x, levelY[FLOOR], 2 + k * 14, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
    };
    if (prefersReducedMotion()) {
      for (let i = 0; i < 240; i++) step(1 / 30);
      draw();
      return;
    }
    let raf = 0;
    let prev = 0;
    let on = false;
    const frame = (t: number) => {
      const dt = prev ? Math.min(0.05, (t - prev) / 1000) : 0;
      prev = t;
      step(dt);
      draw();
      if (on) raf = requestAnimationFrame(frame);
    };
    const start = () => {
      if (on || document.hidden) return;
      on = true;
      prev = 0;
      raf = requestAnimationFrame(frame);
    };
    const stop = () => {
      on = false;
      cancelAnimationFrame(raf);
    };
    // A warm start, so the funnel is already flowing when it scrolls in.
    for (let i = 0; i < 90; i++) step(1 / 30);
    draw();
    let visible = false;
    const io = new IntersectionObserver((e) => {
      visible = e.some((x) => x.isIntersecting);
      if (visible) start();
      else stop();
    });
    io.observe(el);
    const onVis = () => (document.hidden ? stop() : visible && start());
    document.addEventListener('visibilitychange', onVis);
    return () => {
      stop();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [W, steps]);
  return (
    <div class="funnel__flow" ref={wrap} aria-hidden="true">
      <canvas ref={canvas} style={{ width: `${W}px`, height: `${H}px` }} />
    </div>
  );
}
