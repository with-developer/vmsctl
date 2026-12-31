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
export const IconDown = () => (
  <Icon size={14}>
    <path d="M6 9l6 6 6-6" />
  </Icon>
);
export const IconKey = () => (
  <Icon size={14}>
    <circle cx="8" cy="15" r="4" />
    <path d="M11 12.5 20 4M16 8l3 3" />
  </Icon>
);
export const IconCheck = () => (
  <Icon size={14}>
    <path d="M5 12.5l4.5 4.5L19 7.5" />
  </Icon>
);
export const IconClose = () => (
  <Icon size={14}>
    <path d="M6 6l12 12M18 6L6 18" />
  </Icon>
);
export const IconCalendar = () => (
  <Icon size={14}>
    <path d="M4 6h16v14H4zM4 10.5h16M8.5 3.5V7M15.5 3.5V7" />
  </Icon>
);
/** The mark of vmsctl: the shape of docs/brand, in the accent colour, as is the favicon. */
export const Logo = ({ size = 22 }: { size?: number }) => (
  <svg className="logo" width={size} height={size} viewBox="0 0 80 80" aria-hidden="true">
    <rect width="80" height="80" rx="18" />
    <path d="M20 42l13 13 27-30" />
  </svg>
);
/** A host that sent nothing for long. */
export const IconSilent = () => (
  <Icon size={16}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 7v5l3.5 2" />
  </Icon>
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
