const darkPreference = "(prefers-color-scheme: dark)";

// The saved theme is set on <html> by public/theme.js before the first paint.
export function isDark(): boolean {
  const set = document.documentElement.dataset.theme;
  return set ? set === "dark" : matchMedia(darkPreference).matches;
}

export function watchSystemTheme(setDark: (dark: boolean) => void): () => void {
  const media = matchMedia(darkPreference);
  const sync = () => {
    if (!document.documentElement.dataset.theme) setDark(media.matches);
  };
  media.addEventListener("change", sync);
  sync();
  return () => media.removeEventListener("change", sync);
}
