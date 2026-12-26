// @vitest-environment happy-dom
import { beforeEach, describe, expect, test, vi } from "vitest";
import type { Setting } from "@/api/types";

const api = vi.hoisted(() => ({ putDnsRules: vi.fn(), putSetting: vi.fn() }));
vi.mock("@/api", () => api);

import {
  cloneDnsRules,
  dnsRulesPayload,
  moveItem,
  normalizeDnsRules,
  resolveDnsMode,
  saveDnsSettings,
} from "./dnsModel";

const setting = (fields: Partial<Setting>) => fields as Setting;

describe("the mode a service stores", () => {
  test("reads the mode it knows as it is", () => {
    for (const mode of ["off", "service", "hijack"] as const)
      expect(resolveDnsMode(setting({ dnsMode: mode }))).toBe(mode);
  });

  // a service that predates the mode carries the decision in the opt-out, and
  // anything but an explicit refusal there is the historical interception
  test("falls back to the opt-out when no mode is stored", () => {
    expect(resolveDnsMode(setting({ dnsHijack: "no" }))).toBe("off");
    expect(resolveDnsMode(setting({ dnsMode: "", dnsHijack: "no" }))).toBe(
      "off",
    );
    expect(resolveDnsMode(setting({ dnsHijack: "yes" }))).toBe("hijack");
    expect(resolveDnsMode(setting({ dnsHijack: "default" }))).toBe("hijack");
    expect(resolveDnsMode(setting({}))).toBe("hijack");
  });

  // an unrecognised value must never read as interception; configure.ResolveDnsMode
  // refuses one on a write and resolves one to off on a read
  test("reads a mode this build does not know as off", () => {
    expect(resolveDnsMode(setting({ dnsMode: "hijackk" as never }))).toBe(
      "off",
    );
  });
});

describe("ordered multi-upstream rules", () => {
  test("normalizes multi-upstream rules while preserving single-server legacy shape", () => {
    const normalized = normalizeDnsRules([
      {
        server: "https://dns.google/dns-query",
        upstreams: [
          " https://dns.google/dns-query ",
          "https://cloudflare-dns.com/dns-query",
          "https://dns.google/dns-query",
        ],
        policy: "parallel",
        domains: "geosite:google",
        outbound: "proxy",
      },
      {
        server: "223.5.5.5",
        upstream: "223.5.5.5",
        policy: "single",
        domains: "geosite:cn",
        outbound: "direct",
      },
      {
        upstream: "https://doh1.example/dns-query\nhttps://doh2.example/dns-query",
        domains: "",
        outbound: "proxy",
      },
    ]);

    expect(normalized).toEqual([
      {
        server: "https://dns.google/dns-query",
        upstreams: [
          "https://dns.google/dns-query",
          "https://cloudflare-dns.com/dns-query",
        ],
        policy: "parallel",
        domains: "geosite:google",
        outbound: "proxy",
      },
      {
        server: "223.5.5.5",
        domains: "geosite:cn",
        outbound: "direct",
      },
      {
        server: "https://doh1.example/dns-query",
        upstreams: [
          "https://doh1.example/dns-query",
          "https://doh2.example/dns-query",
        ],
        policy: "fallback",
        domains: "",
        outbound: "proxy",
      },
    ]);
  });

  test("deep-clones upstreams arrays and serializes ordered payload cleanly", () => {
    const original = [
      {
        server: "https://a.example/dns-query",
        upstreams: [
          "https://a.example/dns-query",
          "   ",
          "https://b.example/dns-query",
        ],
        policy: "fallback",
        domains: "",
        outbound: "proxy",
      },
      {
        server: "1.1.1.1",
        upstreams: ["1.1.1.1", ""],
        policy: "fallback",
        domains: "geosite:cn",
        outbound: "direct",
      },
    ];
    const cloned = cloneDnsRules(original);
    expect(moveItem(cloned[0].upstreams!, 2, 0)).toBe(true);
    expect(original[0].upstreams?.[0]).toBe("https://a.example/dns-query");

    expect(dnsRulesPayload(cloned)).toEqual([
      {
        server: "https://b.example/dns-query",
        upstreams: [
          "https://b.example/dns-query",
          "https://a.example/dns-query",
        ],
        policy: "fallback",
        domains: "",
        outbound: "proxy",
      },
      {
        server: "1.1.1.1",
        domains: "geosite:cn",
        outbound: "direct",
      },
    ]);
  });
});

describe("saving the DNS dialog", () => {
  const rules = [{ server: "1.1.1.1", domains: "", outbound: "direct" }];

  beforeEach(() => {
    api.putDnsRules.mockReset().mockResolvedValue({});
    api.putSetting.mockReset().mockResolvedValue({});
  });

  test("writes only what changed", async () => {
    expect(
      await saveDnsSettings({
        mode: "hijack",
        storedMode: "hijack",
        rules,
        rulesDirty: false,
      }),
    ).toEqual({ status: "saved", rules: false, mode: false });
    expect(api.putDnsRules).not.toHaveBeenCalled();
    expect(api.putSetting).not.toHaveBeenCalled();
  });

  test("stores the rules before the mode that activates them", async () => {
    const order: string[] = [];
    api.putDnsRules.mockImplementation(async () => void order.push("rules"));
    api.putSetting.mockImplementation(async () => void order.push("mode"));
    expect(
      await saveDnsSettings({
        mode: "service",
        storedMode: "hijack",
        rules,
        rulesDirty: true,
      }),
    ).toEqual({ status: "saved", rules: true, mode: true });
    expect(api.putSetting).toHaveBeenCalledExactlyOnceWith({
      dnsMode: "service",
    });
    expect(order).toEqual(["rules", "mode"]);
  });

  // dropping them would make switching the mode back on a different
  // configuration, and nothing would have read them in the meantime
  test("keeps the rules an off mode puts out of reach", async () => {
    expect(
      await saveDnsSettings({
        mode: "off",
        storedMode: "hijack",
        rules,
        rulesDirty: true,
      }),
    ).toEqual({ status: "saved", rules: false, mode: true });
    expect(api.putDnsRules).not.toHaveBeenCalled();
    expect(api.putSetting).toHaveBeenCalledExactlyOnceWith({ dnsMode: "off" });
  });

  test("stores nothing and keeps the form as it was when the rules are refused", async () => {
    api.putDnsRules.mockRejectedValueOnce(new Error("bad upstream"));
    const result = await saveDnsSettings({
      mode: "service",
      storedMode: "hijack",
      rules,
      rulesDirty: true,
    });
    expect(result.status).toBe("failed");
    expect(api.putSetting).not.toHaveBeenCalled();
  });

  test("reports the half that landed so the retry owes only the mode", async () => {
    api.putSetting.mockRejectedValueOnce(new Error("mode refused"));
    const result = await saveDnsSettings({
      mode: "service",
      storedMode: "hijack",
      rules,
      rulesDirty: true,
    });
    expect(result).toEqual({ status: "partial", error: "mode refused" });
  });

  test("reports a refused mode on its own as nothing stored", async () => {
    api.putSetting.mockRejectedValueOnce(new Error("mode refused"));
    expect(
      await saveDnsSettings({
        mode: "off",
        storedMode: "hijack",
        rules,
        rulesDirty: false,
      }),
    ).toEqual({ status: "failed", error: "mode refused" });
  });
});
