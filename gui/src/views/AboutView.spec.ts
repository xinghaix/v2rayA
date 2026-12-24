// @vitest-environment happy-dom
import { afterEach, describe, expect, test, vi } from "vitest";
import { DEFAULT_REPO_URL, UPSTREAM_REPO_URL } from "@/lib/repo";
import { mountWithApp } from "@/test/mount";
import About from "./AboutView.vue";

describe("the about dialog", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  test("shows fork provenance, current and upstream GitHub links, and upstream discussions", () => {
    const w = mountWithApp(About);
    expect(w.text()).toContain("A web client for its own Xray-based core");
    expect(w.text()).toContain("Founded by @mzz2017");
    expect(w.text()).toContain("xinghaix/v2rayA ← v2rayA/v2rayA");

    const current = w.find(`a[href="${DEFAULT_REPO_URL}"]`);
    expect(current.exists()).toBe(true);
    expect(current.text()).toContain("Current Repo");
    expect(current.attributes("target")).toBe("_blank");
    expect(current.attributes("rel")).toBe("noreferrer");

    const upstream = w.find(`a[href="${UPSTREAM_REPO_URL}"]`);
    expect(upstream.exists()).toBe(true);
    expect(upstream.text()).toContain("Upstream GitHub");
    expect(upstream.attributes("target")).toBe("_blank");

    const discussions = w.find(`a[href="${UPSTREAM_REPO_URL}/discussions"]`);
    expect(discussions.exists()).toBe(true);
    w.unmount();
  });

  test("collapses to a single upstream GitHub button when built from upstream", () => {
    vi.stubEnv("VITE_REPO_URL", UPSTREAM_REPO_URL);
    const w = mountWithApp(About);
    expect(w.text()).not.toContain("←");
    expect(w.find(`a[href="${DEFAULT_REPO_URL}"]`).exists()).toBe(false);

    const upstream = w.find(`a[href="${UPSTREAM_REPO_URL}"]`);
    expect(upstream.exists()).toBe(true);
    expect(upstream.text()).toBe("GitHub");
    expect(w.find(`a[href="${UPSTREAM_REPO_URL}/discussions"]`).exists()).toBe(
      true,
    );
    w.unmount();
  });
});
