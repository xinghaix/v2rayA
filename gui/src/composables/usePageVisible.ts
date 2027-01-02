// Reactive page visibility state shared across views and composables so
// background tabs can pause polling and trim high-frequency WebSocket streams.
import { getCurrentScope, onScopeDispose, readonly, ref, type Ref } from "vue";

const visible = ref(
  typeof document === "undefined" ? true : !document.hidden,
);
let listeners = 0;

function onVisibilityChange() {
  if (typeof document !== "undefined") {
    visible.value = !document.hidden;
  }
}

export function usePageVisible(): Readonly<Ref<boolean>> {
  if (typeof document !== "undefined") {
    visible.value = !document.hidden;
    if (listeners === 0) {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    listeners++;
    if (getCurrentScope()) {
      onScopeDispose(() => {
        listeners = Math.max(0, listeners - 1);
        if (listeners === 0) {
          document.removeEventListener("visibilitychange", onVisibilityChange);
        }
      });
    }
  }
  return readonly(visible);
}
