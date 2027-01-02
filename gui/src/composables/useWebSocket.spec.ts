// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { createMessageSocket, WS_CLOSE_SESSION_REVOKED } from "./useWebSocket";

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  url: string;
  readyState = 0;
  sent: string[] = [];
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(data);
  }

  close() {
    this.readyState = 3;
    this.closed = true;
  }

  emitOpen() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  emitClose(code: number) {
    this.readyState = 3;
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

test("sends subscribe topics on open, deduplicates identical lists, and re-sends on reconnect", () => {
  const socket = createMessageSocket({
    onMessage: vi.fn(),
    onOpen: vi.fn(),
  });
  socket.setTopics?.(["running_state", "catalog_changed", "traffic"]);
  socket.start();
  expect(FakeWebSocket.instances[0].sent).toEqual([]);

  FakeWebSocket.instances[0].emitOpen();
  expect(FakeWebSocket.instances[0].sent).toEqual([
    JSON.stringify({
      type: "subscribe",
      topics: ["running_state", "catalog_changed", "traffic"],
    }),
  ]);

  // Identical topic list is not resent.
  socket.setTopics?.(["running_state", "catalog_changed", "traffic"]);
  expect(FakeWebSocket.instances[0].sent).toHaveLength(1);

  // Switching view/visibility sends the updated list immediately.
  socket.setTopics?.(["running_state", "catalog_changed"]);
  expect(FakeWebSocket.instances[0].sent).toHaveLength(2);
  expect(JSON.parse(FakeWebSocket.instances[0].sent[1])).toEqual({
    type: "subscribe",
    topics: ["running_state", "catalog_changed"],
  });

  // After reconnect, the latest topic selection is re-sent automatically.
  FakeWebSocket.instances[0].emitClose(1000);
  vi.advanceTimersByTime(1000);
  FakeWebSocket.instances[1].emitOpen();
  expect(FakeWebSocket.instances[1].sent).toEqual([
    JSON.stringify({
      type: "subscribe",
      topics: ["running_state", "catalog_changed"],
    }),
  ]);
  socket.stop();
});
