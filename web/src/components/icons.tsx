import type { ReactNode } from "react";

/** Inline icons (24px grid, stroke only), so the page loads no icon font and no extra request. */
function Icon({ children, size = 18 }: { children: ReactNode; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}

export const IconServer = () => (
  <Icon>
    <rect x="3" y="4" width="18" height="6.5" rx="2" />
    <rect x="3" y="13.5" width="18" height="6.5" rx="2" />
    <path d="M7 7.25h.01M7 16.75h.01" />
  </Icon>
);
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
export const IconAlert = () => (
  <Icon>
    <path d="M12 3.5 2.8 19.5h18.4L12 3.5zM12 10v4.5M12 17.2h.01" />
  </Icon>
);
export const IconClock = () => (
  <Icon>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 7v5l3 2" />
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
