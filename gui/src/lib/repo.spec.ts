import { describe, expect, test } from "vitest";
import {
  DEFAULT_REPO_URL,
  UPSTREAM_REPO_URL,
  normalizeRepoUrl,
  repoSlug,
  resolveRepoLinks,
} from "./repo";

describe("normalizeRepoUrl", () => {
  test("strips trailing slashes, .git, query, hash and credentials", () => {
    expect(
      normalizeRepoUrl(
        "https://user:token@github.com/xinghaix/v2rayA.git/?a=1#top",
      ),
    ).toBe("https://github.com/xinghaix/v2rayA");
    expect(normalizeRepoUrl("  https://github.com/v2rayA/v2rayA///  ")).toBe(
      "https://github.com/v2rayA/v2rayA",
    );
  });

  test("rejects non-http(s), empty and root-only URLs", () => {
    expect(normalizeRepoUrl("")).toBe("");
    expect(normalizeRepoUrl("javascript:alert(1)")).toBe("");
    expect(normalizeRepoUrl("git@github.com:xinghaix/v2rayA.git")).toBe("");
    expect(normalizeRepoUrl("https://github.com/")).toBe("");
  });
});

describe("repoSlug", () => {
  test("returns owner/repo for GitHub and host/path for other hosts", () => {
    expect(repoSlug("https://github.com/xinghaix/v2rayA")).toBe(
      "xinghaix/v2rayA",
    );
    expect(repoSlug("https://gitlab.example.com/team/v2rayA")).toBe(
      "gitlab.example.com/team/v2rayA",
    );
  });
});

describe("resolveRepoLinks", () => {
  test("defaults to fork links alongside upstream links", () => {
    const links = resolveRepoLinks();
    expect(links.isFork).toBe(true);
    expect(links.current).toBe(DEFAULT_REPO_URL);
    expect(links.upstream).toBe(UPSTREAM_REPO_URL);
    expect(links.currentSlug).toBe("xinghaix/v2rayA");
    expect(links.upstreamSlug).toBe("v2rayA/v2rayA");
    expect(links.currentReleases).toBe(`${DEFAULT_REPO_URL}/releases`);
    expect(links.upstreamReleases).toBe(`${UPSTREAM_REPO_URL}/releases`);
    expect(links.discussions).toBe(`${UPSTREAM_REPO_URL}/discussions`);
  });

  test("collapses to single-repo mode when current matches upstream ignoring case and .git", () => {
    const links = resolveRepoLinks("https://github.com/v2raya/v2raya.git/");
    expect(links.isFork).toBe(false);
    expect(links.current).toBe(UPSTREAM_REPO_URL);
    expect(links.upstream).toBe(UPSTREAM_REPO_URL);
    expect(links.currentReleases).toBe(`${UPSTREAM_REPO_URL}/releases`);
    expect(links.discussions).toBe(`${UPSTREAM_REPO_URL}/discussions`);
  });

  test("supports arbitrary fork URLs and keeps discussions pointing upstream", () => {
    const links = resolveRepoLinks("https://github.com/alice/v2rayA-custom/");
    expect(links.isFork).toBe(true);
    expect(links.current).toBe("https://github.com/alice/v2rayA-custom");
    expect(links.currentSlug).toBe("alice/v2rayA-custom");
    expect(links.currentReleases).toBe(
      "https://github.com/alice/v2rayA-custom/releases",
    );
    expect(links.upstreamReleases).toBe(`${UPSTREAM_REPO_URL}/releases`);
    expect(links.discussions).toBe(`${UPSTREAM_REPO_URL}/discussions`);
  });
});
