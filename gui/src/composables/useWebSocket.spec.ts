// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { createMessageSocket, WS_CLOSE_SESSION_REVOKED } from "./useWebSocket";

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  url: string;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }

  close() {
    this.closed = true;
  }

  emitOpen() {
    this.onopen?.(new Event("open"));
  }

  emitClose(code: number) {
    this.onclose?.({ code } as CloseEvent);
  }
}

const originalWebSocket = globalThis.WebSocket;

beforeEach(() => {
  vi.useFakeTimers();
  FakeWebSocket.instances = [];
  localStorage.clear();
  localStorage.setItem("token", "tok-1");
  globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
});

afterEach(() => {
  vi.useRealTimers();
  globalThis.WebSocket = originalWebSocket;
  localStorage.clear();
});

test("stops reconnecting and invokes onRevoked immediately on close code 4401", () => {
  const onOpen = vi.fn();
  const onRevoked = vi.fn();
  const onDisconnectCheck = vi.fn();

  const socket = createMessageSocket({
    onMessage: vi.fn(),
    onOpen,
    onRevoked,
    onDisconnectCheck,
  });
  socket.start();
  expect(FakeWebSocket.instances).toHaveLength(1);
  FakeWebSocket.instances[0].emitOpen();
  FakeWebSocket.instances[0].emitClose(WS_CLOSE_SESSION_REVOKED);

  expect(onRevoked).toHaveBeenCalledTimes(1);
  expect(onDisconnectCheck).not.toHaveBeenCalled();

  vi.advanceTimersByTime(60_000);
  expect(FakeWebSocket.instances).toHaveLength(1);
});

test("triggers onDisconnectCheck on failed handshake and abnormal 1006 close", () => {
  const onRevoked = vi.fn();
  const onDisconnectCheck = vi.fn();

  const socket = createMessageSocket({
    onMessage: vi.fn(),
    onOpen: vi.fn(),
    onRevoked,
    onDisconnectCheck,
  });
  socket.start();
  // Failed handshake (never opened, e.g. HTTP 401 after sleep)
  FakeWebSocket.instances[0].emitClose(1006);
  expect(onRevoked).not.toHaveBeenCalled();
  expect(onDisconnectCheck).toHaveBeenCalledTimes(1);

  // Reconnect opens, then reverse proxy drops with 1006
  vi.advanceTimersByTime(1000);
  expect(FakeWebSocket.instances).toHaveLength(2);
  FakeWebSocket.instances[1].emitOpen();
  FakeWebSocket.instances[1].emitClose(1006);
  expect(onDisconnectCheck).toHaveBeenCalledTimes(2);

  // Normal close (1000) after open reconnects without auth probe
  vi.advanceTimersByTime(1000);
  expect(FakeWebSocket.instances).toHaveLength(3);
  FakeWebSocket.instances[2].emitOpen();
  FakeWebSocket.instances[2].emitClose(1000);
  expect(onDisconnectCheck).toHaveBeenCalledTimes(2);

  socket.stop();
});
