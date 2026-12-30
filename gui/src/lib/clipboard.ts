// Copying text: prefers the async Clipboard API in secure contexts, and falls
// back synchronously to DOM selection + execCommand("copy") on plain HTTP LAN
// origins (where navigator.clipboard is undefined) or when writeText rejects.

function clipboardContainer(): HTMLElement {
  const active = document.activeElement;
  if (active instanceof HTMLElement) {
    const overlay = active.closest<HTMLElement>(".v-overlay__content");
    if (overlay) return overlay;
  }
  const overlays = document.querySelectorAll<HTMLElement>(
    ".v-overlay--active .v-overlay__content",
  );
  if (overlays.length > 0) return overlays[overlays.length - 1];
  return document.body;
}

function attachPlainTextCopy(target: HTMLElement, text: string): () => void {
  const onCopy = (event: ClipboardEvent) => {
    event.stopPropagation();
    if (!event.clipboardData) return;
    event.preventDefault();
    event.clipboardData.setData("text/plain", text);
  };
  target.addEventListener("copy", onCopy);
  return () => target.removeEventListener("copy", onCopy);
}

// Primary HTTP/iOS Safari path: Range selection on a selectable <span> avoids
// readonly-textarea selection bugs, virtual-keyboard flashes, and dialog focus
// traps on mobile WebKit while preserving newlines and exact plain text.
function copyWithSelection(text: string, container: HTMLElement): boolean {
  const selection = window.getSelection?.();
  if (!selection || typeof document.createRange !== "function") return false;

  const active = document.activeElement;
  const focusedInput =
    active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement
      ? active
      : null;
  const savedRanges: Range[] = [];
  for (let i = 0; i < selection.rangeCount; i++) {
    savedRanges.push(selection.getRangeAt(i).cloneRange());
  }

  const span = document.createElement("span");
  span.textContent = text;
  span.setAttribute("aria-hidden", "true");
  span.style.position = "fixed";
  span.style.top = "0";
  span.style.left = "0";
  span.style.opacity = "0";
  span.style.pointerEvents = "none";
  span.style.whiteSpace = "pre";
  span.style.fontSize = "16px";
  span.style.userSelect = "text";
  span.style.setProperty("-webkit-user-select", "text");

  const detach = attachPlainTextCopy(span, text);
  container.appendChild(span);
  try {
    focusedInput?.blur();
    const range = document.createRange();
    range.selectNodeContents(span);
    selection.removeAllRanges();
    selection.addRange(range);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    detach();
    selection.removeAllRanges();
    for (const range of savedRanges) {
      try {
        selection.addRange(range);
      } catch {
        // Ignore detached ranges.
      }
    }
    span.remove();
    focusedInput?.focus({ preventScroll: true });
  }
}

// Secondary DOM fallback: mounted inside the active dialog overlay so Vuetify's
// focus trap does not pull focus away from the temporary textarea.
function copyWithTextarea(text: string, container: HTMLElement): boolean {
  const previousFocus =
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
  const area = document.createElement("textarea");
  area.value = text;
  area.readOnly = true;
  area.setAttribute("readonly", "");
  area.setAttribute("aria-hidden", "true");
  area.tabIndex = -1;
  area.style.position = "fixed";
  area.style.top = "0";
  area.style.left = "0";
  area.style.width = "2em";
  area.style.height = "2em";
  area.style.padding = "0";
  area.style.border = "0";
  area.style.outline = "none";
  area.style.boxShadow = "none";
  area.style.background = "transparent";
  area.style.opacity = "0";
  area.style.pointerEvents = "none";
  area.style.fontSize = "16px";
  area.style.userSelect = "text";
  area.style.setProperty("-webkit-user-select", "text");

  const detach = attachPlainTextCopy(area, text);
  container.appendChild(area);
  try {
    area.focus({ preventScroll: true });
    area.select();
    area.setSelectionRange(0, area.value.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    detach();
    area.remove();
    previousFocus?.focus({ preventScroll: true });
  }
}

function copyViaDom(text: string): boolean {
  const container = clipboardContainer();
  return (
    copyWithSelection(text, container) || copyWithTextarea(text, container)
  );
}

export async function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to the DOM copy path in restricted contexts.
    }
  }
  if (!copyViaDom(text)) throw new Error("copy command failed");
}
