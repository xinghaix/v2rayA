// @vitest-environment happy-dom
import { afterEach, describe, expect, test, vi } from "vitest";
import { nextTick } from "vue";
import { closeAllBanners, showBanner } from "@/composables/useBanner";
import { mountWithApp } from "@/test/mount";
import BannerHost from "./BannerHost.vue";

describe("BannerHost", () => {
  afterEach(() => {
    closeAllBanners();
  });

  test("renders multiple external link actions and dismisses on close", async () => {
    showBanner({
      key: "newVersion",
      kind: "info",
      text: "New version available: 2.5.19",
      actions: [
        {
          label: "Fork Releases",
          href: "https://github.com/xinghaix/v2rayA/releases",
          title: "xinghaix/v2rayA",
        },
        {
          label: "Upstream Releases",
          href: "https://github.com/v2rayA/v2rayA/releases",
          title: "v2rayA/v2rayA",
        },
      ],
    });

    const w = mountWithApp(BannerHost);
    const forkLink = w.find(
      'a[href="https://github.com/xinghaix/v2rayA/releases"]',
    );
    const upstreamLink = w.find(
      'a[href="https://github.com/v2rayA/v2rayA/releases"]',
    );
    expect(forkLink.exists()).toBe(true);
    expect(forkLink.text()).toBe("Fork Releases");
    expect(forkLink.attributes("target")).toBe("_blank");
    expect(forkLink.attributes("rel")).toBe("noreferrer");
    expect(forkLink.attributes("title")).toBe("xinghaix/v2rayA");

    expect(upstreamLink.exists()).toBe(true);
    expect(upstreamLink.text()).toBe("Upstream Releases");
    expect(upstreamLink.attributes("target")).toBe("_blank");

    await w.get('button[aria-label="Cancel"]').trigger("click");
    await nextTick();
    expect(w.find(".v-banner").exists()).toBe(false);
    w.unmount();
  });

  test("keeps backward compatibility with single callback action", async () => {
    const onClick = vi.fn();
    showBanner({
      key: "login",
      kind: "warning",
      text: "Cannot find v2rayA",
      action: { label: "Refresh", onClick },
    });

    const w = mountWithApp(BannerHost);
    const btn = w
      .findAll("button")
      .find((item) => item.text().trim() === "Refresh");
    expect(btn).toBeDefined();
    await btn!.trigger("click");
    expect(onClick).toHaveBeenCalledOnce();
    w.unmount();
  });
});
