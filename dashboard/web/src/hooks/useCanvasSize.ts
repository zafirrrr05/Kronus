import { useEffect, useRef, useState } from "react";

export interface CanvasSize {
  width: number;
  height: number;
  dpr: number;
}

/** Keeps a canvas's backing store matched to its CSS size and devicePixelRatio. The context
    transform is set (not scaled cumulatively), so drawing code works in CSS pixels. */
export function useCanvasSize() {
  const ref = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState<CanvasSize>({ width: 0, height: 0, dpr: 1 });
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const apply = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      const width = Math.round(rect.width * dpr);
      const height = Math.round(rect.height * dpr);
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      canvas.getContext("2d")?.setTransform(dpr, 0, 0, dpr, 0, 0);
      setSize((old) => (old.width === rect.width && old.height === rect.height && old.dpr === dpr ? old : { width: rect.width, height: rect.height, dpr }));
    };
    apply();
    const observer = new ResizeObserver(apply);
    observer.observe(canvas);
    return () => observer.disconnect();
  }, []);
  return { ref, size };
}
