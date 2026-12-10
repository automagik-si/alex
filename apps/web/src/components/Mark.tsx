import type { ReactNode } from 'react';
import { BRAND_MARKS, isBrandId, type BrandId } from '../data/brandMarks';

/** Small non-brand glyphs for origins that are places rather than companies. */
const GLYPHS = {
  local: <><path d="M2 4.5h4.2l1.3 1.5H14v7.5H2z" /><path className="au" d="M6 10h4" /></>,
  cli: <><path d="M3 4.5l4 3.5-4 3.5" /><path className="au" d="M9 12h4.5" /></>,
  device: <><path d="M3.5 3.5h9v7h-9z" /><path d="M1.5 12.75h13" /></>,
  ide: <><path d="M2 3.5h12v9H2z" /><path d="M6.5 6.5L5 8l1.5 1.5M9.5 6.5L11 8 9.5 9.5" /></>,
  ci: <><circle cx="8" cy="8" r="5.5" /><path d="M5.6 8.2l1.7 1.7 3.2-3.7" /></>,
  issues: <><circle cx="8" cy="8" r="5.5" /><circle cx="8" cy="8" r="1.2" /></>,
  reviews: <><circle cx="4.5" cy="4" r="1.5" /><circle cx="4.5" cy="12" r="1.5" /><circle cx="11.5" cy="12" r="1.5" /><path d="M4.5 5.5v5M11.5 10.5V7A2.5 2.5 0 0 0 9 4.5H8" /></>,
  chat: <path d="M2.5 3.5h11V11H7l-3 2.5V11H2.5z" />,
  email: <><path d="M2 4h12v8.5H2z" /><path d="M2 4.5l6 4.5 6-4.5" /></>,
  calendar: <><path d="M2.5 4h11v9h-11z" /><path d="M2.5 7h11M5.5 2.5v3M10.5 2.5v3" /></>,
  docs: <><path d="M4 2.5h5.5L12 5v8.5H4z" /><path d="M6 8h4M6 10.5h4" /></>,
  voice: <path d="M3 6.5v3M5.5 4.5v7M8 3v10M10.5 5v6M13 6.5v3" />,
  // Step II data points
  omni: <><path d="M2.5 3.5h11V11H7l-3 2.5V11H2.5z" /><path className="au" d="M5.5 7.25h5" /></>,
  db: <><ellipse cx="8" cy="4" rx="5" ry="1.75" /><path d="M3 4v8c0 .97 2.24 1.75 5 1.75s5-.78 5-1.75V4" /><path className="au" d="M3 8c0 .97 2.24 1.75 5 1.75S13 8.97 13 8" /></>,
  bus: <><path d="M2 4.5h12M2 11.5h12" /><path className="au" d="M4.5 8h7" /><circle cx="4.5" cy="8" r="0.6" /></>,
  // A terminal window with a prompt, and the key it may carry
  ssh: <><path d="M2 3.5h12v9H2z" /><path d="M4.25 6.5l1.75 1.5-1.75 1.5" /><circle className="au" cx="9.1" cy="9.6" r="1.1" /><path className="au" d="M10.2 9.6h2.6M12 9.6v1.1" /></>,
  // A lens over a heartbeat: traces read, never written
  langwatch: <><circle cx="7" cy="7" r="4.75" /><path d="M10.4 10.4l3.35 3.35" /><path className="au" d="M3.6 7.1h1.35l.85-1.7 1.45 3.4.85-1.7h1.3" /></>,
  linear: <><path d="M3 4.5h10M3 8h10M3 11.5h6" /><path className="au" d="M11 10.5l1.2 1.2 2-2.4" /></>,
} satisfies Record<string, ReactNode>;

export type GlyphId = keyof typeof GLYPHS;
export type MarkId = BrandId | GlyphId;

const isGlyphId = (id: string): id is GlyphId => id in GLYPHS;

/** A brand mark or glyph by id. Unknown ids render an empty slot, never an error. */
export function Mark({ id }: { id: string }) {
  if (isGlyphId(id)) {
    return (
      <span className="mark" aria-hidden="true">
        <svg className="glyph" viewBox="0 0 16 16">{GLYPHS[id]}</svg>
      </span>
    );
  }
  if (!isBrandId(id)) return <span className="mark" aria-hidden="true" />;
  const mark = BRAND_MARKS[id];
  const tone = mark.tone ? `mark is-${mark.tone}` : 'mark';
  // Brand SVGs are static, first-party strings from data/brandMarks.ts.
  if (mark.kind === 'svg') return <span className={tone} aria-hidden="true" dangerouslySetInnerHTML={{ __html: mark.svg }} />;
  return (
    <span className={tone} aria-hidden="true">
      <img src={mark.src} alt="" decoding="async" />
    </span>
  );
}
