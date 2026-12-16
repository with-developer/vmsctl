// Applies the saved theme before the page is first drawn: index.html loads this file as a plain (not module) script in its head,
// so it runs before the body is painted. It is a file, not an inline script, because the server's Content-Security-Policy allows
// scripts only from the server itself. The dashboard reads the theme from <html data-theme> (src/lib/theme.ts) and the button in
// src/App.tsx sets it; without one the system theme applies (src/styles.css).
(function () {
  try {
    var theme = localStorage.getItem("hostlint.theme"); // the key keeps the old name (ADR 0017); src/App.tsx writes it
    if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
  } catch (e) {
    // The storage is unavailable (blocked, a private window): the system theme stays.
  }
})();
