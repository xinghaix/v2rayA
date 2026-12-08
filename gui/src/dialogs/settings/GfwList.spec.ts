// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { enableAutoUnmount, flushPromises } from "@vue/test-utils";
import { mountWithApp } from "@/test/mount";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import en from "@/locales/en";

const api = vi.hoisted(() => ({
  getGfwList: vi.fn(),
  putGfwList: vi.fn(),
  deleteGfwList: vi.fn(),
}));
vi.mock("@/api", () => api);

import GfwListDialog from "./GfwList.vue";

enableAutoUnmount(afterEach);

const mirrorUrl =
  "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat";

beforeEach(() => {
  vi.resetAllMocks();
  closeAllNotices();
  api.getGfwList.mockResolvedValue({ downloadLink: "" });
  api.putGfwList.mockResolvedValue({
    localGFWListVersion: "2026-12-08",
    alreadyUpToDate: false,
    downloadLink: "",
  });
  api.deleteGfwList.mockResolvedValue({});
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

describe("the GFWList update dialog", () => {
  test("loads the persisted custom link on mount and saves link only without downloading", async () => {
    api.getGfwList.mockResolvedValue({ downloadLink: mirrorUrl });
    api.putGfwList.mockResolvedValue({ downloadLink: mirrorUrl });

    const w = mountWithApp(GfwListDialog, {
      props: { localVersion: "2026-12-08" },
    });
    await flushPromises();

    expect(api.getGfwList).toHaveBeenCalledOnce();
    const input = w.get<HTMLInputElement>("input");
    expect(input.element.value).toBe(mirrorUrl);

    await input.setValue(`  ${mirrorUrl}  `);
    await buttonByText(w, en.gfwList.saveLink).trigger("click");
    await flushPromises();

    expect(api.putGfwList).toHaveBeenCalledWith({
      downloadLink: mirrorUrl,
      saveOnly: true,
    });
    expect(noticeState.current?.text).toBe(en.gfwList.linkSaved);
    expect(w.emitted("close")).toEqual([[]]);
  });

  test("clears the saved custom link when saving an empty input", async () => {
    api.getGfwList.mockResolvedValue({ downloadLink: mirrorUrl });
    api.putGfwList.mockResolvedValue({ downloadLink: "" });

    const w = mountWithApp(GfwListDialog, {
      props: { localVersion: "2026-12-08" },
    });
    await flushPromises();

    await w.get("input").setValue("");
    await buttonByText(w, en.gfwList.saveLink).trigger("click");
    await flushPromises();

    expect(api.putGfwList).toHaveBeenCalledWith({
      downloadLink: "",
      saveOnly: true,
    });
    expect(noticeState.current?.text).toBe(en.gfwList.linkCleared);
  });

  test("rejects an invalid URL before sending a request", async () => {
    const w = mountWithApp(GfwListDialog, {
      props: { localVersion: "2026-12-08" },
    });
    await flushPromises();

    await w.get("input").setValue("ftp://example.com/geosite.dat");
    await buttonByText(w, en.gfwList.saveLink).trigger("click");
    await flushPromises();

    expect(api.putGfwList).not.toHaveBeenCalled();
    expect(noticeState.current?.text).toBe(en.gfwList.wrongCustomLink);
  });

  test("updates using the trimmed custom link and still works if GET /gfwList fails", async () => {
    api.getGfwList.mockRejectedValue(new Error("404"));
    const w = mountWithApp(GfwListDialog, {
      props: { localVersion: "2026-12-08" },
    });
    await flushPromises();

    await w.get("input").setValue(` ${mirrorUrl} `);
    await buttonByText(w, en.operations.update).trigger("click");
    await flushPromises();

    expect(api.putGfwList).toHaveBeenCalledWith({ downloadLink: mirrorUrl });
    expect(noticeState.current?.text).toBe(en.gfwList.updated);
    expect(w.emitted("close")).toEqual([[true]]);
  });
});
