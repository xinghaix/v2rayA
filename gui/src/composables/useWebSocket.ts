import { onScopeDispose } from "vue";
import { apiRoot } from "@/api/client";
import type { WsMessage } from "@/api/types";

// The backend's message socket, with the reconnect the old App.vue had:
// 1 s after the first drop, doubling to 30 s, back to 1 s once a connection
// succeeds. Messages are not replayed, so every open — the first one too —
// asks the caller to re-sync what it may have missed.
export interface MessageSocket {
  start(): void;
  stop(): void;
  setTopics?(topics: string[]): void;
}

export const WS_CLOSE_SESSION_REVOKED = 4401;

export interface MessageSocketHandlers {
  onMessage(msg: WsMessage): void;
  onOpen(): void;
  onRevoked?(): void;
  onDisconnectCheck?(): void;
}

export function createMessageSocket(
  handlers: MessageSocketHandlers,
): MessageSocket {
  let ws: WebSocket | null = null;
  let retries = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  let desiredTopics: string[] | null = null;
  let lastSentTopicKey = "";

  function sendTopics(force = false) {
    if (!desiredTopics || !ws || typeof ws.send !== "function") return;
    // WebSocket.OPEN is 1; tolerate fake test sockets that omit readyState.
    const openState =
      typeof WebSocket !== "undefined" && typeof WebSocket.OPEN === "number"
        ? WebSocket.OPEN
        : 1;
    if (
      typeof ws.readyState === "number" &&
      ws.readyState !== openState
    ) {
      return;
    }
    const key = desiredTopics.join(",");
    if (!force && key === lastSentTopicKey) return;
    try {
      ws.send(JSON.stringify({ type: "subscribe", topics: desiredTopics }));
      lastSentTopicKey = key;
    } catch {
      // Socket closed mid-send; onopen will re-send after reconnect.
    }
  }

  function url(): string {
    let root = apiRoot();
    if (!root.trim() || root.startsWith("/"))
      root = location.protocol + "//" + location.host + root;
    const u = new URL(root);
    const proto = u.protocol === "https:" ? "wss" : "ws";
    let base = u.pathname;
    if (base.endsWith("/api")) base = base.slice(0, -4);
    return `${proto}://${u.host}${base}/api/message?Authorization=${encodeURIComponent(localStorage.getItem("token") ?? "")}`;
  }

  function connect() {
    if (stopped) return;
    let opened = false;
    const socket = new WebSocket(url());
    ws = socket;
    socket.onopen = () => {
      opened = true;
      retries = 0;
      lastSentTopicKey = "";
      sendTopics(true);
      handlers.onOpen();
    };
    socket.onmessage = (ev) => {
      if (!ev.data) return;
      let msg: unknown;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        // a proxy's error page or a truncated frame is not a message
        return;
      }
      handlers.onMessage(msg as Parameters<typeof handlers.onMessage>[0]);
    };
    socket.onclose = (ev) => {
      socket.onmessage = null;
      if (ws === socket) ws = null;
      lastSentTopicKey = "";
      if (stopped) return;
      if (ev?.code === WS_CLOSE_SESSION_REVOKED) {
        stopped = true;
        handlers.onRevoked?.();
        return;
      }
      // Browser WebSockets hide HTTP 401 on reconnect and reverse proxies may
      // rewrite close code 4401 to 1006. Trigger a single auth check so idle
      // revoked sessions sign out instead of retrying forever.
      if (!opened || ev?.code === 1006) {
        handlers.onDisconnectCheck?.();
      }
      const delay = Math.min(1000 * 2 ** retries, 30_000);
      retries++;
      timer = setTimeout(() => {
        timer = null;
        if (ws === null && !stopped) connect();
      }, delay);
    };
  }

  return {
    start() {
      stopped = false;
      if (ws) ws.close();
      connect();
    },
    stop() {
      stopped = true;
      lastSentTopicKey = "";
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (ws) {
        // detach first: onclose would otherwise schedule a reconnect
        ws.onclose = null;
        ws.close();
        ws = null;
      }
    },
    setTopics(topics: string[]) {
      desiredTopics = [...topics];
      sendTopics(false);
    },
  };
}

/** useMessageSocket binds a socket to the current effect scope: it stops when the scope does. */
export function useMessageSocket(
  handlers: MessageSocketHandlers,
): MessageSocket {
  const socket = createMessageSocket(handlers);
  onScopeDispose(() => socket.stop());
  return socket;
}
