import { createI18n } from "vue-i18n";
import en from "../locales/en";

const localeLoaders = {
  zh: () => import("../locales/zh"),
  fa: () => import("../locales/fa-ir"),
  ru: () => import("../locales/ru"),
  pt: () => import("../locales/pt-br"),
  ko: () => import("../locales/ko"),
};

const supportedLocales = new Set(["en", ...Object.keys(localeLoaders)]);

let initialLocale = "en";
const _lang = typeof localStorage === "undefined" ? "" : localStorage["_lang"];
if (_lang && supportedLocales.has(_lang)) {
  initialLocale = _lang;
} else if (typeof window !== "undefined" && window.navigator?.languages) {
  for (let l of window.navigator.languages) {
    l = l.split("-")[0];
    if (supportedLocales.has(l)) {
      initialLocale = l;
      break;
    }
  }
}

// Composition mode: components use $t through the global injection, and
// scripts use i18n.global. Plurals are t(key, n); $tc is gone.
// Russian counts in three forms: 1 (не 11), 2–4 (не 12–14), the rest;
// the other locales use vue-i18n's default two or three choices.
const russian = (choice, choicesLength) => {
  if (choicesLength < 3) return choice === 1 ? 0 : 1;
  const mod10 = choice % 10;
  const mod100 = choice % 100;
  if (mod10 === 1 && mod100 !== 11) return 0;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return 1;
  return 2;
};

const i18n = createI18n({
  locale: initialLocale,
  messages: { en },
  fallbackLocale: "en",
  legacy: false,
  pluralRules: { ru: russian },
});
if (typeof document !== "undefined") {
  document.documentElement.lang = initialLocale;
}

const loadedLocales = new Set(["en"]);
const inFlightLocales = new Map();

export async function ensureLocaleLoaded(flag) {
  if (!flag || loadedLocales.has(flag)) return;
  const loader = localeLoaders[flag];
  if (!loader) return;
  let pending = inFlightLocales.get(flag);
  if (!pending) {
    pending = loader()
      .then((mod) => {
        i18n.global.setLocaleMessage(flag, mod.default ?? mod);
        loadedLocales.add(flag);
      })
      .finally(() => {
        inFlightLocales.delete(flag);
      });
    inFlightLocales.set(flag, pending);
  }
  await pending;
}

export function ensureInitialLocale() {
  return ensureLocaleLoaded(initialLocale);
}

export default i18n;
