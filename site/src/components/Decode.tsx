/**
 * A figure that decodes like a terminal readout when it first scrolls into view: its digits cycle,
 * then lock in from left to right. Screen readers get the final text only; with reduced motion it
 * is just the text.
 */
import { useEffect, useRef, useState } from 'preact/hooks';
import { prefersReducedMotion } from '../hooks';

/** `text` with its digits from position k·(digits) onward replaced by random ones. */
export function scramble(text: string, k: number, rand: () => number = Math.random): string {
  const digits = (text.match(/\d/g) ?? []).length;
  const locked = Math.floor(k * (digits + 1));
  let i = 0;
  return text.replace(/\d/g, (d) => (i++ < locked ? d : String(Math.floor(rand() * 10))));
}

export function Decode({ text, delay = 0, duration = 900 }: { text: string; delay?: number; duration?: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [shown, setShown] = useState(() => (prefersReducedMotion() ? text : scramble(text, 0)));
  useEffect(() => {
    if (prefersReducedMotion()) {
      setShown(text);
      return;
    }
    let raf = 0;
    const run = () => {
      const start = performance.now() + delay;
      let last = 0;
      const tick = (t: number) => {
        const k = Math.max(0, Math.min(1, (t - start) / duration));
        // About 25 changes a second: fast enough to read as a cipher, slow enough to see digits.
        if (k >= 1 || t - last > 40) {
          last = t;
          setShown(k >= 1 ? text : scramble(text, k));
        }
        if (k < 1) raf = requestAnimationFrame(tick);
      };
      raf = requestAnimationFrame(tick);
    };
    const el = ref.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      run();
      return () => cancelAnimationFrame(raf);
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        io.disconnect();
        run();
      },
      { threshold: 0 },
    );
    io.observe(el);
    return () => {
      io.disconnect();
      cancelAnimationFrame(raf);
    };
  }, [text, delay, duration]);
  return (
    <span class="decode" ref={ref}>
      <span class="sr-only">{text}</span>
      <span aria-hidden="true">{shown}</span>
    </span>
  );
}
