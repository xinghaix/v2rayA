import "@/pwa";
import { ensureInitialLocale } from "@/plugins/i18n";
import { buildApp } from "@/session/boot";

void ensureInitialLocale().finally(() => {
  buildApp().mount("#app");
});
