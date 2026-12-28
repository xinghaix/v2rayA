import type { LanClientMatchType } from "@/api/types";

export const MAX_LAN_CLIENT_NOTE_LENGTH = 64;

const MAC_RE = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;
const IPV4_RE =
  /^(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}$/;
const IPV4_CIDR_RE =
  /^(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}\/([1-9]|[12]\d|3[0-2])$/;
const IPV6_RE =
  /^(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?:\/(?:12[0-8]|1[01]\d|[1-9]\d?))?$/;

export interface ParsedLanClient {
  value: string;
  type: LanClientMatchType;
}

export function parseLanClientInput(raw: string): ParsedLanClient | null {
  const s = raw.trim();
  if (!s) return null;

  if (MAC_RE.test(s)) {
    const normalized = s.replace(/-/g, ":").toUpperCase();
    const firstOctet = parseInt(normalized.slice(0, 2), 16);
    if (
      normalized === "00:00:00:00:00:00" ||
      normalized === "FF:FF:FF:FF:FF:FF" ||
      (firstOctet & 1) === 1
    ) {
      return null;
    }
    return { value: normalized, type: "mac" };
  }

  if (IPV4_RE.test(s)) {
    const first = Number(s.split(".")[0]);
    if (s === "0.0.0.0" || (first >= 224 && first <= 239)) return null;
    return { value: s, type: "ipv4" };
  }

  if (IPV4_CIDR_RE.test(s)) {
    const [ip] = s.split("/");
    const first = Number(ip.split(".")[0]);
    if (first >= 224 && first <= 239) return null;
    return { value: s, type: "cidr" };
  }

  if (IPV6_RE.test(s)) {
    const lower = s.toLowerCase();
    const host = lower.split("/")[0];
    if (host === "::" || host.startsWith("ff")) return null;
    return { value: lower, type: "ipv6" };
  }

  return null;
}
