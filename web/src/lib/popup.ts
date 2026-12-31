/** Where a box that opens from a control goes: under it, or over it where only there is more room, never past the sides of the window. */
export function popupPlace(
  anchor: { left: number; top: number; width: number; height: number },
  box: { width: number; height: number },
  view: { width: number; height: number },
): { left: number; top: number; height: number } {
  const gap = 4, edge = 8;
  const under = view.height - (anchor.top + anchor.height) - gap - edge;
  const over = anchor.top - gap - edge;
  const up = box.height > under && over > under;
  const height = Math.max(0, Math.min(box.height, up ? over : under));
  return {
    left: Math.max(edge, Math.min(anchor.left, view.width - box.width - edge)),
    top: up ? anchor.top - gap - height : anchor.top + anchor.height + gap,
    height,
  };
}

type Box = { left: number; top: number; width: number; height: number };

/** How much of a control is to be seen through all of the boxes around it (the window, and the parts of the page that scroll by themselves). What opened
 * from it goes away where that is none, and only one that is not whole has to be scrolled to. */
export function seen(control: Box, through: Box[]): "none" | "part" | "whole" {
  const cut = { left: control.left, top: control.top, right: control.left + control.width, bottom: control.top + control.height };
  for (const x of through) {
    cut.left = Math.max(cut.left, x.left);
    cut.top = Math.max(cut.top, x.top);
    cut.right = Math.min(cut.right, x.left + x.width);
    cut.bottom = Math.min(cut.bottom, x.top + x.height);
  }
  const width = cut.right - cut.left, height = cut.bottom - cut.top;
  if (width <= 0 || height <= 0) return "none";
  return width >= control.width - 1 && height >= control.height - 1 ? "whole" : "part"; // less than a pixel is a rounding
}

const INITIAL = [..."ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ"];
const VOWEL = ["ㅏ", "ㅐ", "ㅑ", "ㅒ", "ㅓ", "ㅔ", "ㅕ", "ㅖ", "ㅗ", "ㅗㅏ", "ㅗㅐ", "ㅗㅣ", "ㅛ", "ㅜ", "ㅜㅓ", "ㅜㅔ", "ㅜㅣ", "ㅠ", "ㅡ", "ㅡㅣ", "ㅣ"];
const FINAL = ["", "ㄱ", "ㄲ", "ㄱㅅ", "ㄴ", "ㄴㅈ", "ㄴㅎ", "ㄷ", "ㄹ", "ㄹㄱ", "ㄹㅁ", "ㄹㅂ", "ㄹㅅ", "ㄹㅌ", "ㄹㅍ", "ㄹㅎ", "ㅁ", "ㅂ", "ㅂㅅ", "ㅅ", "ㅆ", "ㅇ", "ㅈ", "ㅊ", "ㅋ", "ㅌ", "ㅍ", "ㅎ"];

/** A text as the keys that write it, without case: a Korean syllable is the letters it is made of, as outside of a text field each of them comes as a
 * key of its own and nothing puts them together. */
export function keystrokes(text: string): string {
  return text.normalize("NFC").toLowerCase().replace(/[가-힣]/g, (c) => {
    const n = c.charCodeAt(0) - 0xac00;
    return INITIAL[Math.floor(n / 588)] + VOWEL[Math.floor((n % 588) / 28)] + FINAL[n % 28];
  });
}

/** The option that typing leads to: the next one that begins with it, from the one after `from` on for a single letter (typed again it goes
 * on to the next), and from `from` itself while a word is typed. -1: none does. */
export function typeahead(names: string[], from: number, typed: string): number {
  const text = keystrokes(typed);
  if (!text) return -1;
  const letter = [...text].every((c) => c === text[0]);
  const wanted = letter ? text[0] : text;
  for (let k = letter ? 1 : 0; k < names.length + (letter ? 1 : 0); k++) {
    const i = (Math.max(from, 0) + k) % names.length;
    if (keystrokes(names[i]).startsWith(wanted)) return i;
  }
  return -1;
}
