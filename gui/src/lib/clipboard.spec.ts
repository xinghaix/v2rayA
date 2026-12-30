// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { copyText } from "./clipboard";

const originalClipboard = navigator.clipboard;
const originalIsSecureContext = window.isSecureContext;
const originalExecCommand = document.execCommand;

function setClipboardEnv(
  secure: boolean,
  clipboard: { writeText: (text: string) => Promise<void> } | undefined,
) {
  Object.defineProperty(window, "isSecureContext", {
    value: secure,
    configurable: true,
  });
  Object.defineProperty(navigator, "clipboard", {
    value: clipboard,
    configurable: true,
  });
}

beforeEach(() => {
  document.body.innerHTML = "";
});

afterEach(() => {
  Object.defineProperty(window, "isSecureContext", {
    value: originalIsSecureContext,
    configurable: true,
  });
  Object.defineProperty(navigator, "clipboard", {
    value: originalClipboard,
    configurable: true,
  });
  Object.defineProperty(document, "execCommand", {
    value: originalExecCommand,
    configurable: true,
    writable: true,
  });
  document.body.innerHTML = "";
});

describe("copyText", () => {
  test("uses navigator.clipboard.writeText in a secure context", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    setClipboardEnv(true, { writeText });

    await copyText("fan.571589.xyz");
    expect(writeText).toHaveBeenCalledWith("fan.571589.xyz");
  });

  test("falls back to DOM copy when navigator.clipboard is absent over plain HTTP inside a dialog", async () => {
    setClipboardEnv(false, undefined);
    const overlay = document.createElement("div");
    overlay.className = "v-overlay v-overlay--active";
    const content = document.createElement("div");
    content.className = "v-overlay__content";
    const trigger = document.createElement("button");
    content.appendChild(trigger);
    overlay.appendChild(content);
    document.body.appendChild(overlay);
    trigger.focus();

    let mountedParent: Node | null = null;
    let copiedPlainText = "";
    let whiteSpace = "";
    let userSelect = "";
    const execCommand = vi.fn((cmd: string) => {
      expect(cmd).toBe("copy");
      const span = content.querySelector("span[aria-hidden='true']");
      expect(span).toBeTruthy();
      mountedParent = span!.parentNode;
      whiteSpace = (span as HTMLElement).style.whiteSpace;
      userSelect = (span as HTMLElement).style.userSelect;
      const evt = new Event("copy", { bubbles: true, cancelable: true });
      Object.defineProperty(evt, "clipboardData", {
        value: {
          setData: (type: string, value: string) => {
            if (type === "text/plain") copiedPlainText = value;
          },
        },
      });
      span!.dispatchEvent(evt);
      return true;
    });
    Object.defineProperty(document, "execCommand", {
      value: execCommand,
      configurable: true,
      writable: true,
    });

    await copyText("domain(suffix:fan.571589.xyz) -> proxy");

    expect(execCommand).toHaveBeenCalledOnce();
    expect(mountedParent).toBe(content);
    expect(whiteSpace).toBe("pre");
    expect(userSelect).toBe("text");
    expect(copiedPlainText).toBe("domain(suffix:fan.571589.xyz) -> proxy");
    expect(content.querySelector("span[aria-hidden='true']")).toBeNull();
  });

  test("falls back to textarea inside the active dialog if selection copy returns false", async () => {
    setClipboardEnv(false, undefined);
    const overlay = document.createElement("div");
    overlay.className = "v-overlay v-overlay--active";
    const content = document.createElement("div");
    content.className = "v-overlay__content";
    overlay.appendChild(content);
    document.body.appendChild(overlay);

    let sawTextareaInsideOverlay = false;
    const execCommand = vi
      .fn()
      .mockReturnValueOnce(false)
      .mockImplementationOnce(() => {
        const area = content.querySelector("textarea[aria-hidden='true']");
        sawTextareaInsideOverlay =
          area instanceof HTMLTextAreaElement &&
          area.value === "line1\nline2" &&
          area.readOnly;
        return true;
      });
    Object.defineProperty(document, "execCommand", {
      value: execCommand,
      configurable: true,
      writable: true,
    });

    await copyText("line1\nline2");

    expect(execCommand).toHaveBeenCalledTimes(2);
    expect(sawTextareaInsideOverlay).toBe(true);
    expect(content.querySelector("textarea")).toBeNull();
  });

  test("falls back to DOM copy if navigator.clipboard.writeText rejects in a secure context", async () => {
    const writeText = vi
      .fn()
      .mockRejectedValue(new DOMException("Denied", "NotAllowedError"));
    setClipboardEnv(true, { writeText });
    const execCommand = vi.fn().mockReturnValue(true);
    Object.defineProperty(document, "execCommand", {
      value: execCommand,
      configurable: true,
      writable: true,
    });

    await copyText("fallback-text");
    expect(writeText).toHaveBeenCalledOnce();
    expect(execCommand).toHaveBeenCalledOnce();
  });

  test("rejects when every copy strategy fails", async () => {
    setClipboardEnv(false, undefined);
    Object.defineProperty(document, "execCommand", {
      value: vi.fn().mockReturnValue(false),
      configurable: true,
      writable: true,
    });

    await expect(copyText("cannot-copy")).rejects.toThrow(
      "copy command failed",
    );
  });
});
