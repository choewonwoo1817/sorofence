import type { Lang } from "./i18n";

const key = "orbitguard.lang";

// Browsers can disallow even reading window.localStorage in embedded views.
export function readLanguage(): Lang {
  try {
    return window.localStorage.getItem(key) === "ko" ? "ko" : "en";
  } catch {
    return "en";
  }
}

export function saveLanguage(language: Lang): void {
  try {
    window.localStorage.setItem(key, language);
  } catch {
    // The current tab still uses the language held in React state.
  }
}
