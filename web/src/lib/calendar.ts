// The days of a calendar and what is typed for one. Every day is YYYY-MM-DD, in UTC.
import { addDays, realDay } from "./waiver";

/** The day that was typed: 2027-03-31, with dots, slashes or spaces for the hyphens, without a 0 in front, as 20270331 or as 2027년 3월 31일. The year
 * comes first, as 03/04 is two days to two people. null: it is no day. */
export function parseDay(typed: string): string | null {
  const text = typed.normalize("NFKC").trim();
  const m = /^(\d{4})(\d{2})(\d{2})$/.exec(text) ?? /^(\d{4})(?:\s*[-./년]\s*|\s+)(\d{1,2})(?:\s*[-./월]\s*|\s+)(\d{1,2})\s*[.일]?$/.exec(text);
  if (!m) return null;
  const day = `${m[1]}-${m[2].padStart(2, "0")}-${m[3].padStart(2, "0")}`;
  return realDay(day) ? day : null;
}

/** The days of a month in weeks from Sunday, with the days of the months beside it that fill the first and the last. */
export function monthDays(month: string): string[][] {
  const first = new Date(`${month}-01T00:00:00Z`);
  const day = new Date(first);
  day.setUTCDate(1 - first.getUTCDay());
  const weeks: string[][] = [];
  do {
    weeks.push(
      Array.from({ length: 7 }, () => {
        const s = day.toISOString().slice(0, 10);
        day.setUTCDate(day.getUTCDate() + 1);
        return s;
      }),
    );
  } while (day.getUTCMonth() === first.getUTCMonth());
  return weeks;
}

/** The same day n months on, or the last of that month where it has no such day. */
export function addMonths(day: string, n: number): string {
  const [y, m, d] = day.split("-").map(Number);
  const last = new Date(Date.UTC(y, m + n, 0)).getUTCDate();
  return new Date(Date.UTC(y, m - 1 + n, Math.min(d, last))).toISOString().slice(0, 10);
}

/** A day kept from min to max. One after the year 9999 has a sign and more digits, and is after every max. */
export function clampDay(day: string, min: string, max: string): string {
  return day.startsWith("+") || day > max ? max : day < min ? min : day;
}

/** Where a key moves the focus in a calendar, as in the WAI-ARIA date picker: the arrows by a day and a week, Home and End to the ends of the week,
 * Page Up and Page Down by a month, with Shift by a year. null: the key is no move, and the browser keeps it. */
export function calendarMove(press: { key: string; shiftKey?: boolean; ctrlKey?: boolean; metaKey?: boolean; altKey?: boolean }, day: string): string | null {
  if (press.ctrlKey || press.metaKey || press.altKey) return null;
  const page = press.key === "PageUp" ? -1 : press.key === "PageDown" ? 1 : 0;
  if (page) return addMonths(day, page * (press.shiftKey ? 12 : 1));
  if (press.shiftKey) return null;
  const weekday = new Date(`${day}T00:00:00Z`).getUTCDay();
  const by = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7, Home: -weekday, End: 6 - weekday }[press.key];
  return by === undefined ? null : addDays(day, by);
}
