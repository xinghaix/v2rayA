<!--
Standard bilingual GitHub Release notes format template for xinghaix/v2rayA.
Rules:
1. Keep English and Chinese combined in one GitHub Release body, strictly English first, then Chinese, ending with the Full Changelog compare link.
2. Do NOT commit per-release notes files (e.g. `.github/release-notes/<tag>.md`) into the repository. This file only pins the format; write the actual release notes directly into the GitHub Release body (via `gh release create` / `gh release edit` or the GitHub Releases UI).
3. `.github/workflows/release_ghcr.yml` preserves any existing non-empty GitHub Release body untouched and only generates a bilingual EN-then-ZH fallback when the release does not yet exist or its body is empty.
-->

## English

### Highlights
- **Feature / Change Title**: Concise summary of the user-facing impact and key defaults.

### What's Changed
#### Features
- Describe new capabilities clearly.

#### Performance & Improvements
- Describe efficiency, UX, or architecture improvements.

#### Bug Fixes
- Describe fixed bugs and edge cases.

### Docker & Binaries
- **Multi-arch Docker image (GHCR)**: `ghcr.io/xinghaix/v2raya:<tag>` (`linux/amd64`, `linux/arm64`, `linux/arm/v7`, `linux/riscv64`)
- **Prebuilt binaries**: `v2raya` and `v2raya_core` for `x64`, `arm64`, `armv7`, and `riscv64`, plus `web.tar.gz` and `.sha256.txt` checksums attached below.

---

## 中文

### 核心亮点
- **功能 / 变更标题**：简要说明面向用户的变化与默认行为。

### 更新内容
#### 新增功能
- 清晰描述新增能力。

#### 性能与体验优化
- 描述性能、内存、交互或架构优化。

#### 问题修复
- 描述修复的问题与边界场景。

### Docker 与二进制包
- **多架构 Docker 镜像（GHCR）**：`ghcr.io/xinghaix/v2raya:<tag>`（支持 `linux/amd64`、`linux/arm64`、`linux/arm/v7`、`linux/riscv64`）
- **预编译二进制**：下方附件包含 `x64`、`arm64`、`armv7`、`riscv64` 架构的 `v2raya` / `v2raya_core`、`web.tar.gz` 以及对应 `.sha256.txt` 校验文件。

---

**Full Changelog / 完整变更记录**: https://github.com/xinghaix/v2rayA/compare/<prev_tag>...<tag>
