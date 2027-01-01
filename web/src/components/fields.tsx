// The fields that the dashboard draws itself, in place of the browser's: a choice, a day and a search. What they decide is in lib/popup.ts and
// lib/calendar.ts, where it is tested.
import { type KeyboardEvent, type ReactNode, type RefObject, useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { addMonths, calendarMove, clampDay, monthDays, parseDay } from "../lib/calendar";
import { useI18n } from "../lib/i18n";
import { popupPlace, seen, typeahead } from "../lib/popup";
import { rovingMove } from "../lib/roving";
import { realDay, utcDay } from "../lib/waiver";
import { IconCalendar, IconCheck, IconChevron, IconClose, IconDown } from "./icons";

/** A box that opens from a control, over everything else on the page: in the top layer, which nothing cuts off, or by its z-index in a browser without
 * popovers. It follows the control as the page scrolls or changes; a press outside of both, another address, and a control that is no longer to be
 * seen close it. */
function usePopup(control: RefObject<HTMLElement | null>, open: boolean, close: () => void): RefObject<HTMLDivElement | null> {
  const box = useRef<HTMLDivElement>(null);
  const closing = useRef(close);
  closing.current = close;
  useLayoutEffect(() => {
    const el = box.current, from = control.current;
    if (!open || !el || !from) return;
    const view = () => ({ left: 0, top: 0, width: document.documentElement.clientWidth, height: innerHeight });
    const shown = () => {
      const through: Parameters<typeof seen>[1] = [view()]; // and the parts of the page around it that cut off what scrolls out of them
      for (let x = from.parentElement; x && x !== document.body; x = x.parentElement) if (getComputedStyle(x).overflowY !== "visible") through.push(x.getBoundingClientRect());
      return seen(from.getBoundingClientRect(), through);
    };
    if (shown() !== "whole") from.scrollIntoView({ block: "nearest" });
    el.showPopover?.();
    const place = () => {
      const anchor = from.getBoundingClientRect();
      if (shown() === "none") return closing.current();
      const scrolled = el.scrollTop; // as high as it likes to be, for a moment
      el.style.minWidth = `${anchor.width}px`;
      el.style.maxHeight = "";
      const own = el.getBoundingClientRect();
      const at = popupPlace(anchor, own, view());
      el.style.left = `${at.left}px`;
      el.style.top = `${at.top}px`;
      if (at.height < own.height) el.style.maxHeight = `${at.height}px`;
      el.scrollTop = scrolled;
    };
    place();
    const moved = (e: Event) => !(e.target instanceof Node && el.contains(e.target)) && place();
    const outside = (e: PointerEvent) => !(e.target instanceof Node && (el.contains(e.target) || from.contains(e.target))) && closing.current();
    const left = () => closing.current();
    let frame = 0;
    const sizes = new ResizeObserver(() => {
      cancelAnimationFrame(frame); // not at once: to place it can change its own size
      frame = requestAnimationFrame(place);
    });
    for (const x of [document.body, from, el]) sizes.observe(x);
    addEventListener("scroll", moved, true);
    addEventListener("resize", place);
    addEventListener("pointerdown", outside, true);
    addEventListener("hashchange", left);
    return () => {
      sizes.disconnect();
      cancelAnimationFrame(frame);
      removeEventListener("scroll", moved, true);
      removeEventListener("resize", place);
      removeEventListener("pointerdown", outside, true);
      removeEventListener("hashchange", left);
    };
  }, [open, control]);
  return box;
}

/** An option: its value, its name, and what is said of it in a second line. */
export type Option = [value: string, text: string, note?: string];

/**
 * A choice of one of many: a button that opens the list of them (the WAI-ARIA select-only combobox). The focus stays on the button; the arrows, Page Up
 * and Page Down, Home, End and typing go through the list, Enter, Space and Tab choose, and Escape leaves the choice as it was. A value that is not among
 * the options is shown as it is. id: the button's, for a label in front of it; label: its name where there is none. children: what the button
 * shows instead of the option's name. again: tells of the option that is shown already too, when it is chosen.
 */
export function Select({ label, id: given, value, options, onChange, again, className = "select", children }: { label?: string; id?: string; value: string; options: Option[]; onChange: (value: string) => void; again?: boolean; className?: string; children?: ReactNode }) {
  const own = useId();
  const id = given ?? own;
  const button = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(""); // by its value: the options can change while the list is open
  const close = useCallback(() => setOpen(false), []);
  const box = usePopup(button, open, close);
  const typed = useRef({ text: "", at: 0 });
  const pointer = useRef<{ x: number; y: number } | null>(null);
  const place = (v: string) => options.findIndex(([x]) => x === v);
  const chosen = place(value);
  const at = Math.max(place(active), 0);

  // The one that the keyboard moved to is in view. One under the pointer is already, and a list that moved under it would take it to the next.
  const byKeys = useRef(true);
  useLayoutEffect(() => {
    const list = box.current, row = list?.querySelector<HTMLElement>(".option.active");
    if (!open || !list || !row || !byKeys.current) return;
    const edge = 4, top = row.offsetTop - edge, bottom = row.offsetTop + row.offsetHeight + edge;
    if (top < list.scrollTop) list.scrollTop = top;
    else if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
  }, [open, at, box]);

  function go(i: number) {
    byKeys.current = true;
    if (options[i]) setActive(options[i][0]);
  }
  function show(i = Math.max(chosen, 0)) {
    pointer.current = null;
    go(i);
    setOpen(true);
  }
  function choose(i: number) {
    setOpen(false);
    if (options[i] && (again || options[i][0] !== value)) onChange(options[i][0]);
  }
  function type(key: string) {
    const now = Date.now();
    typed.current = { text: (now - typed.current.at < 700 ? typed.current.text : "") + key, at: now };
    const from = open ? at : chosen;
    const found = typeahead(options.map(([, text]) => text), from, typed.current.text);
    if (!open) show(found >= 0 ? found : undefined);
    else if (found >= 0) go(found);
  }
  function keyDown(e: KeyboardEvent) {
    const { key } = e;
    const typing = key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey;
    const word = Date.now() - typed.current.at < 700 && typed.current.text !== "";
    if (typing && (key !== " " || word)) type(key);
    else if (e.ctrlKey || e.metaKey) return;
    else if (!open) {
      if (!["ArrowDown", "ArrowUp", "Enter", " "].includes(key)) return;
      show();
    } else if (key === "Tab") return choose(at); // and the focus goes on
    else if (key === "Escape") close();
    else if (key === "Enter" || key === " " || (key === "ArrowUp" && e.altKey)) choose(at);
    else {
      const to = key === "PageDown" ? at + 10 : key === "PageUp" ? at - 10 : rovingMove(e, { row: at, col: 0 }, options.length, 1)?.row;
      if (to !== undefined) go(Math.max(0, Math.min(options.length - 1, to)));
      else if (!/^(Arrow|Page|Home|End)/.test(key)) return; // those are the list's while it is open, and do not scroll the page
    }
    e.preventDefault();
    e.stopPropagation();
  }
  return (
    <span className={className}>
      <button
        ref={button}
        type="button"
        role="combobox"
        className="select-button"
        id={id}
        tabIndex={0} // Safari's Tab goes past a button that does not say so, and not past a select
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? `${id}-list` : undefined}
        aria-activedescendant={open && options.length > 0 ? `${id}-${at}` : undefined}
        // Safari does not give a button the focus for a press, and takes it from the button that has it
        onMouseDown={(e) => e.preventDefault()}
        onClick={() => {
          button.current?.focus({ preventScroll: true });
          if (open) close();
          else show();
        }}
        onKeyDown={keyDown}
        onKeyUp={(e) => e.key === " " && e.preventDefault() /* Firefox presses the button when the key comes up */}
        onBlur={close}
      >
        {children ?? <span className="select-value">{options[chosen]?.[1] ?? value}</span>}
        {!children && <IconDown />}
      </button>
      {open && (
        <div ref={box} popover="manual" className="popup options" id={`${id}-list`} role="listbox" aria-label={label} aria-labelledby={label ? undefined : `${id}-name`} onMouseDown={(e) => e.preventDefault() /* the focus stays on the button */}>
          {options.map(([v, text, note], i) => (
            <div
              key={v}
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === chosen}
              className={`option${i === at ? " active" : ""}`}
              onMouseMove={(e) => {
                // a list that opens or moves under a pointer that rests is no choice of it
                const was = pointer.current;
                pointer.current = { x: e.clientX, y: e.clientY };
                if (!was || (was.x === e.clientX && was.y === e.clientY) || i === at) return;
                byKeys.current = false;
                setActive(v);
              }}
              onClick={() => choose(i)}
            >
              <span className="option-text">
                {text}
                {note && <span className="option-note">{note}</span>}
              </span>
              {i === chosen && <IconCheck />}
            </div>
          ))}
        </div>
      )}
    </span>
  );
}

/** A choice with its name in front of it: a filter of a list, or its order. */
export function SelectField({ label, value, options, onChange }: { label: string; value: string; options: Option[]; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <span className="select-field">
      <label
        id={`${id}-name`}
        htmlFor={id}
        onClick={(e) => {
          e.preventDefault(); // the focus alone, as for a select of the browser
          document.getElementById(id)?.focus();
        }}
      >
        {label}
      </label>
      <Select id={id} value={value} options={options} onChange={onChange} />
    </span>
  );
}

/** A day (YYYY-MM-DD, in UTC) with its name over it: a field to type it in, and a calendar that a button or the down arrow opens. onChange is called with the
 * day that was typed, or with the text as it is while it is no day: whether that will do is the form's to say (describedBy, the ID of where it does). */
export function DateField({ label, value, min, max = "9999-12-31", describedBy, onChange }: { label: string; value: string; min: string; max?: string; describedBy?: string; onChange: (day: string) => void }) {
  const { t, lang } = useI18n();
  const id = useId();
  const field = useRef<HTMLSpanElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const [draft, setDraft] = useState<string | null>(null); // the text while it is typed: 2027-3-1 can go on to be 2027-3-15
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(value);
  const close = useCallback(() => {
    if (box.current?.contains(document.activeElement)) opener.current?.focus({ preventScroll: true });
    setOpen(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const box = usePopup(field, open, close);
  const say = (day: string, how: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(lang, { timeZone: "UTC", ...how }).format(new Date(`${day}T00:00:00Z`));
  const month = active.slice(0, 7);
  const byKeys = useRef(true); // the focus follows the keyboard, and stays on the button that turns the pages
  useEffect(() => {
    if (open && byKeys.current) box.current?.querySelector<HTMLElement>('.day[tabindex="0"]')?.focus({ preventScroll: true });
    byKeys.current = true;
  }, [open, active, box]);

  function show(from: HTMLElement) {
    opener.current = from;
    setDraft(null);
    setActive(clampDay(realDay(value) ? value : min, min, max));
    setOpen(true);
  }
  function pick(day: string) {
    if (day < min || day > max) return;
    setDraft(null);
    onChange(day);
    close();
  }
  function keyDown(e: KeyboardEvent) {
    const onDay = (e.target as HTMLElement).closest("[data-day]");
    const to = onDay && calendarMove(e, active);
    if (e.key === "Escape") close();
    else if (onDay && (e.key === "Enter" || e.key === " ")) pick(active);
    else if (to) setActive(clampDay(to, min, max));
    else return;
    e.preventDefault();
    e.stopPropagation();
  }
  // at the first or the last month it stays a button, so that the focus stays on it
  const turn = (name: "previousYear" | "previous" | "next" | "nextYear", n: number) => {
    const end = n < 0 ? month <= min.slice(0, 7) : month >= max.slice(0, 7);
    return (
      <button
        type="button"
        className={`ghost${n < 0 ? " turn-back" : ""}`}
        aria-label={t(`calendar.${name}`)}
        title={t(`calendar.${name}`)}
        aria-disabled={end || undefined}
        tabIndex={0}
        onClick={(e) => {
          e.currentTarget.focus();
          if (end) return;
          byKeys.current = false;
          setActive(clampDay(addMonths(active, n), min, max));
        }}
      >
        <IconChevron open={false} />
        {Math.abs(n) > 1 && <IconChevron open={false} />}
      </button>
    );
  };
  const today = utcDay(new Date());
  const weeks = open ? monthDays(month) : [];
  return (
    <div className="date-field">
      <label htmlFor={id}>{label}</label>
      <span className="date-input" ref={field}>
        <input
          type="text"
          id={id}
          value={draft ?? value}
          placeholder="YYYY-MM-DD"
          autoComplete="off"
          spellCheck={false}
          aria-required="true"
          aria-invalid={(draft === null && (!realDay(value) || value < min || value > max)) || undefined}
          aria-describedby={describedBy}
          onChange={(e) => {
            setDraft(e.target.value);
            onChange(parseDay(e.target.value) ?? e.target.value);
          }}
          onBlur={() => setDraft(null)}
          onKeyDown={(e) => {
            if (e.key !== "ArrowDown" || e.ctrlKey || e.metaKey || e.shiftKey) return;
            e.preventDefault();
            show(e.currentTarget);
          }}
        />
        <button type="button" className="ghost" tabIndex={0} aria-label={t("calendar.open")} title={t("calendar.open")} aria-haspopup="dialog" aria-expanded={open} onMouseDown={(e) => e.preventDefault() /* the calendar would close as it loses the focus, and open again */} onClick={(e) => (open ? close() : show(e.currentTarget))}>
          <IconCalendar />
        </button>
      </span>
      {open && (
        <div
          ref={box}
          popover="manual"
          className="popup calendar"
          role="dialog"
          aria-label={`${label}, ${t("calendar.title")}`}
          tabIndex={-1} // a press between the days leaves the focus in it
          onKeyDown={keyDown}
          onBlur={(e) => e.relatedTarget && !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}
        >
          <div className="calendar-head">
            {turn("previousYear", -12)}
            {turn("previous", -1)}
            <strong id={`${id}-month`} aria-live="polite">
              {say(`${month}-01`, { year: "numeric", month: "long" })}
            </strong>
            {turn("next", 1)}
            {turn("nextYear", 12)}
          </div>
          <div className="calendar-weeks">
            <table role="grid" aria-labelledby={`${id}-month`}>
              <thead>
                <tr>
                  {weeks[0]?.map((d) => (
                    <th key={d} scope="col" abbr={say(d, { weekday: "long" })}>
                      {say(d, { weekday: lang === "ko" ? "narrow" : "short" })}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {weeks.map((week) => (
                  <tr key={week[0]}>
                    {week.map((d) =>
                      d.startsWith(month) ? (
                        <td
                          key={d}
                          className="day"
                          data-day={d}
                          tabIndex={d === active ? 0 : -1}
                          aria-label={say(d, { dateStyle: "full" })}
                          aria-selected={d === value}
                          aria-current={d === today ? "date" : undefined}
                          aria-disabled={d < min || d > max || undefined}
                          onMouseDown={(e) => (d < min || d > max) && e.preventDefault()} // the focus stays where the keys go on from
                        onClick={() => pick(d)}
                        >
                          {Number(d.slice(8))}
                        </td>
                      ) : (
                        <td key={d} />
                      ),
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

/** What a list or the hosts are searched for, with a button to clear it: no browser draws one for the keyboard, and some draw none. */
export function SearchInput({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  const { t } = useI18n();
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <input ref={input} type="search" placeholder={label} aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} />
      {value && (
        <button
          type="button"
          className="ghost search-clear"
          tabIndex={0}
          aria-label={t("search.clear")}
          title={t("search.clear")}
          onClick={() => {
            onChange("");
            input.current?.focus();
          }}
        >
          <IconClose />
        </button>
      )}
    </>
  );
}
