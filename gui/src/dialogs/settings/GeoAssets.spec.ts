// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { enableAutoUnmount, flushPromises } from "@vue/test-utils";
import { mountWithApp } from "@/test/mount";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import en from "@/locales/en";

const api = vi.hoisted(() => ({
  getGeoAssets: vi.fn(),
  putGeoAsset: vi.fn(),
  deleteGeoAsset: vi.fn(),
}));
vi.mock("@/api", () => api);

import GeoAssetsDialog from "./GeoAssets.vue";

enableAutoUnmount(afterEach);

const geoipMirror =
  "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat";
const geositeMirror =
  "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat";

const initialResponse = () => ({
  geoip: {
    url: geoipMirror,
    autoUpdate: "auto_update_at_intervals" as const,
    intervalHours: 24,
    localVersion: "2026-12-08",
    customInstalled: true,
    hasBuiltin: true,
  },
  geosite: {
    url: "",
    autoUpdate: "none" as const,
    intervalHours: 24,
    localVersion: "2026-12-01",
    customInstalled: false,
    hasBuiltin: true,
  },
});

beforeEach(() => {
  vi.resetAllMocks();
  closeAllNotices();
  api.getGeoAssets.mockResolvedValue(initialResponse());
  api.putGeoAsset.mockImplementation(async (body) => ({
    asset: body.asset,
    status: {
      url: body.url,
      autoUpdate: body.autoUpdate,
      intervalHours: body.intervalHours,
      localVersion: "2026-12-08",
      customInstalled: !body.saveOnly || body.asset === "geoip",
      hasBuiltin: true,
    },
  }));
  api.deleteGeoAsset.mockResolvedValue({
    asset: "geoip",
    status: {
      url: geoipMirror,
      autoUpdate: "auto_update_at_intervals",
      intervalHours: 24,
      localVersion: "2026-12-01",
      customInstalled: false,
      hasBuiltin: true,
    },
  });
});

afterEach(() => {
  closeAllNotices();
});

function buttonByText(wrapper: ReturnType<typeof mountWithApp>, label: string) {
  const btn = wrapper
    .findAll("button")
    .find((candidate) => candidate.text().trim() === label);
  if (!btn) throw new Error(`button "${label}" not found`);
  return btn;
}

describe("the GeoIP / GeoSite databases dialog", () => {
  test("loads status, saves GeoIP settings without downloading, and resets to built-in", async () => {
    const w = mountWithApp(GeoAssetsDialog);
    await flushPromises();

    expect(api.getGeoAssets).toHaveBeenCalledOnce();
    const urlInput = w.findAll<HTMLInputElement>("input")[0];
    expect(urlInput.element.value).toBe(geoipMirror);

    await buttonByText(w, en.geoAssets.saveConfig).trigger("click");
    await flushPromises();

    expect(api.putGeoAsset).toHaveBeenCalledWith({
      asset: "geoip",
      url: geoipMirror,
      autoUpdate: "auto_update_at_intervals",
      intervalHours: 24,
      saveOnly: true,
    });
    expect(noticeState.current?.text).toBe("geoip.dat settings saved");
    closeAllNotices();

    await buttonByText(w, en.geoAssets.resetBuiltin).trigger("click");
    await flushPromises();

    expect(api.deleteGeoAsset).toHaveBeenCalledWith("geoip");
    expect(noticeState.current?.text).toBe("geoip.dat reset to built-in copy");
  });

  test("switches to GeoSite tab, rejects invalid URL, and updates valid custom URL", async () => {
    const w = mountWithApp(GeoAssetsDialog);
    await flushPromises();

    await buttonByText(w, "GeoSite (geosite.dat)").trigger("click");
    await flushPromises();

    // Reset button must be disabled when GeoSite uses built-in copy.
    expect(
      buttonByText(w, en.geoAssets.resetBuiltin).attributes("disabled"),
    ).toBeDefined();

    const urlInput = w.findAll<HTMLInputElement>("input")[0];
    await urlInput.setValue("ftp://invalid.example/geosite.dat");
    await buttonByText(w, en.operations.update).trigger("click");
    await flushPromises();

    expect(api.putGeoAsset).not.toHaveBeenCalled();
    expect(noticeState.current?.text).toBe(en.geoAssets.wrongCustomLink);
    closeAllNotices();

    await urlInput.setValue(` ${geositeMirror} `);
    await buttonByText(w, en.operations.update).trigger("click");
    await flushPromises();

    expect(api.putGeoAsset).toHaveBeenCalledWith({
      asset: "geosite",
      url: geositeMirror,
      autoUpdate: "none",
      intervalHours: 24,
    });
    expect(noticeState.current?.text).toBe("geosite.dat updated");
  });
});
