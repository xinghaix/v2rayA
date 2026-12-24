// Upstream and current (fork) repository URLs for About and update banners.
// Builds may inject VITE_REPO_URL / VITE_UPSTREAM_REPO_URL; when both resolve
// to the same repository, the UI collapses to upstream's single-repo links.

export const UPSTREAM_REPO_URL = "https://github.com/v2rayA/v2rayA";
export const DEFAULT_REPO_URL = "https://github.com/xinghaix/v2rayA";

export interface RepoLinks {
  /** Normalized current repository URL. */
  current: string;
  /** Normalized upstream repository URL. */
  upstream: string;
  /** Compact owner/repo label for the current repository. */
  currentSlug: string;
  /** Compact owner/repo label for the upstream repository. */
  upstreamSlug: string;
  /** True when the current repository differs from upstream. */
  isFork: boolean;
  /** Releases page for the current repository. */
  currentReleases: string;
  /** Releases page for the upstream repository. */
  upstreamReleases: string;
  /** Discussions page (stays on upstream when the fork does not host discussions). */
  discussions: string;
}

/** Normalize an HTTP(S) repository URL, stripping credentials, query/hash, trailing slashes and .git. */
export function normalizeRepoUrl(raw?: string | null): string {
  const trimmed = raw?.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const pathname = parsed.pathname.replace(/\/+$/, "").replace(/\.git$/i, "");
    if (!pathname) return "";
    return `${parsed.origin}${pathname}`;
  } catch {
    return "";
  }
}

/** Extract owner/repo for GitHub URLs, or host/path for other Git hosts. */
export function repoSlug(url: string): string {
  try {
    const parsed = new URL(url);
    const pathname = parsed.pathname.replace(/^\/+|\/+$/g, "");
    if (!pathname) return parsed.host;
    return parsed.hostname.toLowerCase() === "github.com"
      ? pathname
      : `${parsed.host}/${pathname}`;
  } catch {
    return url;
  }
}

function repoIdentity(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin.toLowerCase()}${parsed.pathname.toLowerCase()}`;
  } catch {
    return url.toLowerCase();
  }
}

export function resolveRepoLinks(
  currentRaw?: string | null,
  upstreamRaw?: string | null,
): RepoLinks {
  const upstream = normalizeRepoUrl(upstreamRaw) || UPSTREAM_REPO_URL;
  const candidate = normalizeRepoUrl(currentRaw) || DEFAULT_REPO_URL;
  const isFork = repoIdentity(candidate) !== repoIdentity(upstream);
  const current = isFork ? candidate : upstream;
  return {
    current,
    upstream,
    currentSlug: repoSlug(current),
    upstreamSlug: repoSlug(upstream),
    isFork,
    currentReleases: `${current}/releases`,
    upstreamReleases: `${upstream}/releases`,
    discussions: `${upstream}/discussions`,
  };
}

export function getRepoLinks(): RepoLinks {
  const env = import.meta.env as Record<string, string | undefined>;
  return resolveRepoLinks(env.VITE_REPO_URL, env.VITE_UPSTREAM_REPO_URL);
}
