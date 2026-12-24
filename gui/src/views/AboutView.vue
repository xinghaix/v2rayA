<script setup lang="ts">
// About: what v2rayA is, its version, where the docs and the discussions are.
import { useI18n } from "vue-i18n";
import {
  mdiBookOpenPageVariantOutline,
  mdiForumOutline,
  mdiGithub,
  mdiSourceFork,
  mdiWeb,
} from "@mdi/js";
import { getRepoLinks } from "@/lib/repo";
import { useAppStore } from "@/stores/app";

defineOptions({ name: "AboutView" });
const { t } = useI18n();
const store = useAppStore();

const website = "https://daeuniverse.org/";
const repo = getRepoLinks();
</script>

<template>
  <div class="about">
    <v-sheet color="surface-container-low" rounded="xl" class="pa-6 pa-sm-8">
      <div class="about__head mb-2">
        <h1 class="md3-headline-medium">v2rayA</h1>
        <span
          v-if="repo.isFork"
          class="about__repo md3-label-medium text-on-surface-variant"
          dir="ltr"
        >
          {{ repo.currentSlug }} &larr; {{ repo.upstreamSlug }}
        </span>
      </div>
      <p class="md3-body-large mb-1">{{ t("about.intro") }}</p>
      <p class="md3-body-medium mb-1">{{ t("about.protocols") }}</p>
      <p v-if="store.version" class="md3-body-medium text-on-surface-variant">
        {{ t("welcome.default", { version: store.version.version }) }}
      </p>
      <p class="md3-body-medium text-on-surface-variant mt-2">
        {{ t("about.founded") }}
        {{ t("about.local") }}
        {{ t("about.report", { discussions: t("about.discussions") }) }}
      </p>
      <div class="d-flex flex-wrap ga-2 mt-6">
        <v-btn
          variant="tonal"
          :href="website"
          target="_blank"
          rel="noreferrer"
          :prepend-icon="mdiWeb"
          >{{ t("about.website") }}</v-btn
        >
        <template v-if="repo.isFork">
          <v-btn
            variant="tonal"
            color="primary"
            :href="repo.current"
            target="_blank"
            rel="noreferrer"
            :prepend-icon="mdiSourceFork"
            :title="repo.currentSlug"
            >{{ t("about.currentRepo") }}</v-btn
          >
          <v-btn
            variant="tonal"
            :href="repo.upstream"
            target="_blank"
            rel="noreferrer"
            :prepend-icon="mdiGithub"
            :title="repo.upstreamSlug"
            >{{ t("about.upstreamRepo") }}</v-btn
          >
        </template>
        <v-btn
          v-else
          variant="tonal"
          :href="repo.upstream"
          target="_blank"
          rel="noreferrer"
          :prepend-icon="mdiGithub"
          :title="repo.upstreamSlug"
          >GitHub</v-btn
        >
        <v-btn
          variant="tonal"
          href="#docs"
          :prepend-icon="mdiBookOpenPageVariantOutline"
          >{{ t("common.docs") }}</v-btn
        >
        <v-btn
          variant="tonal"
          :href="repo.discussions"
          target="_blank"
          rel="noreferrer"
          :prepend-icon="mdiForumOutline"
          :title="repo.upstreamSlug"
          >{{ t("about.discussions") }}</v-btn
        >
      </div>
    </v-sheet>
  </div>
</template>

<style scoped>
.about {
  overflow-wrap: anywhere;
}
.about__head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px 12px;
}
.about__repo {
  font-family: ui-monospace, "Cascadia Mono", "Fira Mono", Menlo, monospace;
  unicode-bidi: isolate;
}
</style>
