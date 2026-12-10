/** Control glyphs: one hairline weight on a 20 unit grid, coloured by `currentColor`. */
interface IconProps { size?: number }
const box = (size?: number) => (size ? { width: size, height: size } : {});

export const PlusIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M10 4.5v11M4.5 10h11" /></svg>;
export const MicIcon = ({ size }: IconProps) => (
  <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <rect x="7.25" y="2.75" width="5.5" height="9.5" rx="2.75" /><path d="M4.75 9.75a5.25 5.25 0 0 0 10.5 0M10 15v2.5" />
  </svg>
);
export const WaveIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M3.5 8.5v3M6.75 6v8M10 3.5v13M13.25 6.5v7M16.5 8.5v3" /></svg>;
export const SendIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M10 15.5v-11M5.25 9.25 10 4.5l4.75 4.75" /></svg>;
export const StopIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><rect className="is-solid" x="6.25" y="6.25" width="7.5" height="7.5" rx="1.6" /></svg>;
export const CloseIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M5.5 5.5l9 9M14.5 5.5l-9 9" /></svg>;
/** The quiet "this leads somewhere" arrow from `yours`. */
export const ArrowIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M6.5 13.5l7-7M7.75 6.5h5.75v5.75" /></svg>;
export const TickIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M4.75 10.6l3.4 3.4 7.1-7.75" /></svg>;
export const LockIcon = ({ size }: IconProps) => (
  <svg className="ico lock" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <rect x="5" y="9" width="10" height="7.5" rx="1.8" /><path d="M7.25 9V6.9a2.75 2.75 0 0 1 5.5 0V9" />
  </svg>
);
export const KeyIcon = ({ size }: IconProps) => (
  <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <circle cx="7" cy="12.5" r="3.25" /><path d="M9.4 10.1l6.1-6.1M13.25 6.25l1.75 1.75M11.5 8l1.25 1.25" />
  </svg>
);
export const BracesIcon = ({ size }: IconProps) => (
  <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <path d="M7.5 3.5c-1.6 0-2.25.8-2.25 2.1v2.1c0 1.1-.6 1.9-1.75 2.3 1.15.4 1.75 1.2 1.75 2.3v2.1c0 1.3.65 2.1 2.25 2.1M12.5 3.5c1.6 0 2.25.8 2.25 2.1v2.1c0 1.1.6 1.9 1.75 2.3-1.15.4-1.75 1.2-1.75 2.3v2.1c0 1.3-.65 2.1-2.25 2.1" />
  </svg>
);
/** A small circuit: three traces into one live node. Alex tuning his own runtime. */
export const TuneIcon = ({ size }: IconProps) => (
  <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <path d="M3 5.5h4.5l2 2.5M3 14.5h4.5l2-2.5M3 10h5" /><circle cx="12.5" cy="10" r="2.5" /><path d="M15 10h2.5" />
  </svg>
);
export const SunIcon = ({ size }: IconProps) => (
  <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true">
    <circle cx="10" cy="10" r="3.25" /><path d="M10 2.75v1.75M10 15.5v1.75M2.75 10H4.5M15.5 10h1.75M4.9 4.9l1.2 1.2M13.9 13.9l1.2 1.2M15.1 4.9l-1.2 1.2M6.1 13.9l-1.2 1.2" />
  </svg>
);
export const MoonIcon = ({ size }: IconProps) => <svg className="ico" viewBox="0 0 20 20" {...box(size)} aria-hidden="true"><path d="M16 11.6A6.6 6.6 0 0 1 8.4 4a6.6 6.6 0 1 0 7.6 7.6z" /></svg>;
