import type { ReactNode } from "react";

/** Inline icons (24px grid, stroke only), so the page loads no icon font and no extra request. */
function Icon({ children, size = 18 }: { children: ReactNode; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}

export const IconSearch = () => (
  <Icon>
    <circle cx="11" cy="11" r="6.5" />
    <path d="M20 20l-4-4" />
  </Icon>
);
export const IconDownload = () => (
  <Icon>
    <path d="M12 4v11M7.5 11 12 15.5 16.5 11M5 20h14" />
  </Icon>
);
export const IconChevron = ({ open }: { open: boolean }) => (
  <svg className={`icon chevron ${open ? "open" : ""}`} width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M9 6l6 6-6 6" />
  </svg>
);
export const IconKey = () => (
  <Icon size={14}>
    <circle cx="8" cy="15" r="4" />
    <path d="M11 12.5 20 4M16 8l3 3" />
  </Icon>
);
/** The mark of vmsctl, as in docs/brand and the favicon. Its blue is for it and for the keyboard's focus alone. */
export const Logo = ({ size = 22 }: { size?: number }) => (
  <svg className="logo" width={size} height={size} viewBox="0 0 80 80" aria-hidden="true">
    <rect width="80" height="80" rx="18" />
    <path d="M20 42l13 13 27-30" />
  </svg>
);
export const IconMenu = () => (
  <Icon>
    <path d="M4 7h16M4 12h16M4 17h16" />
  </Icon>
);
export const IconExpand = () => (
  <Icon size={14}>
    <path d="M8 9.5 12 5.5l4 4M8 14.5l4 4 4-4" />
  </Icon>
);
