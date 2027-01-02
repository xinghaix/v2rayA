<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useDisplay } from "vuetify";
import dayjs from "dayjs";
import { getTproxyLanClients, getTproxyWhiteIpGroups } from "@/api";
import { errorText } from "@/api/errors";
import type { TproxyLanClients } from "@/api/types";
import {
  useDialog,
  useHotkeys,
  useNotify,
  useUnsavedGuard,
} from "@/composables";
import DocsLink from "@/components/DocsLink.vue";
import type { TunRouteScript } from "@/dialogs/settings/TunRouteScript.vue";
import { useAppStore } from "@/stores/app";
import { useSettings } from "./settings/model";
import {
  pacModes as pacModeItems,
  transparentModes as transparentModeItems,
  transparentTypes as transparentTypeItems,
} from "./settings/options";
import SettingChoice from "./settings/SettingChoice.vue";
import SettingRow from "./settings/SettingRow.vue";

const CustomInboundDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/CustomInbound.vue"),
);
const DnsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/Dns.vue"),
);
const DomainsExcludedDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/DomainsExcluded.vue"),
);
const GeoAssetsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/GeoAssets.vue"),
);
const GfwListDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/GfwList.vue"),
);
const PortsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/Ports.vue"),
);
const RoutingADialog = defineAsyncComponent(
  () => import("@/dialogs/settings/RoutingA.vue"),
);
const TproxyLanClientsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/TproxyLanClients.vue"),
);
const TproxyWhiteIpsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/TproxyWhiteIps.vue"),
);
const TunProcessesDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/TunProcesses.vue"),
);
const TunRouteScriptDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/TunRouteScript.vue"),
);
const AboutDialog = defineAsyncComponent(
  () => import("./settings/AboutDialog.vue"),
);

defineOptions({ name: "SettingsView" });
const { t } = useI18n();
const { width } = useDisplay();
const compact = computed(() => width.value < 600);
const notify = useNotify();
const { open } = useDialog();
const store = useAppStore();
const settings = useSettings();
useUnsavedGuard(() => settings.dirty.value);
const {
  form,
  ready,
  localGFWListVersion,
  localGeositeVersion,
  remoteGFWListVersion,
} = settings;
const saving = ref(false);
function probeURLRule(value: string): true | string {
  if (!value) return true;
  try {
    const url = new URL(value);
    if (
      ["http:", "https:"].includes(url.protocol) &&
      url.hostname &&
      !url.username &&
      !url.password
    )
      return true;
  } catch {
    /* invalid URL */
  }
  return t("nodeProbe.invalidUrl");
}
const formRef = ref<{ validate(): Promise<{ valid: boolean }> } | null>(null);

const lanClients = ref<TproxyLanClients>({ mode: "all", entries: [] });
async function loadLanClients() {
  try {
    const res = await getTproxyLanClients();
    lanClients.value = {
      mode: res.mode || "all",
      entries: res.entries ?? [],
    };
  } catch {
    /* keep default summary if endpoint fails */
  }
}
const lanClientsSummary = computed(() => {
  const enabled = lanClients.value.entries.filter((e) => e.enabled).length;
  if (lanClients.value.mode === "allow") {
    return enabled > 0
      ? t("tproxyLanClients.summary.allowCount", { count: enabled })
      : t("tproxyLanClients.summary.allowEmpty");
  }
  if (lanClients.value.mode === "deny") {
    return enabled > 0
      ? t("tproxyLanClients.summary.denyCount", { count: enabled })
      : t("tproxyLanClients.summary.denyEmpty");
  }
  return t("tproxyLanClients.summary.all");
});

const whiteIpGroups = ref<{ countryCodes: string[]; customIps: string[] }>({
  countryCodes: [],
  customIps: [],
});
async function loadWhiteIpGroups() {
  try {
    const res = await getTproxyWhiteIpGroups();
    whiteIpGroups.value = {
      countryCodes: (res.countryCodes ?? []).filter((c) => c !== "NONE"),
      customIps: res.customIps ?? [],
    };
  } catch {
    /* keep default summary if endpoint fails */
  }
}
const whiteIpGroupLabels: Record<string, string> = {
  CN: "tproxyWhiteIpGroups.cn",
  PRIVATE: "tproxyWhiteIpGroups.private",
  US: "tproxyWhiteIpGroups.us",
  CLOUDFLARE: "tproxyWhiteIpGroups.cloudflare",
};
const whiteIpGroupsHasOverseas = computed(() =>
  whiteIpGroups.value.countryCodes.some(
    (c) => c === "CLOUDFLARE" || c === "US",
  ),
);
const whiteIpGroupsSummary = computed(() => {
  const parts = whiteIpGroups.value.countryCodes.map((c) =>
    whiteIpGroupLabels[c] ? t(whiteIpGroupLabels[c]) : c,
  );
  const customCount = whiteIpGroups.value.customIps.length;
  if (customCount > 0) {
    parts.push(
      t("tproxyWhiteIpGroups.summary.customCount", { count: customCount }),
    );
  }
  return parts.length > 0
    ? parts.join(", ")
    : t("tproxyWhiteIpGroups.summary.none");
});

onMounted(() => {
  settings.load().catch((err) => notify.warning(errorText(err)));
  settings.loadRemoteVersion().catch(() => {});
  void loadLanClients();
  void loadWhiteIpGroups();
});
// Ctrl/Cmd+S saves what changed
useHotkeys((event) => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
    event.preventDefault();
    if (settings.dirty.value && !saving.value) void save();
  }
});

// ---- the transparent proxy's implementation ---------------------------------------
// The mode itself, LAN sharing and IP forwarding are the dashboard's tiles.

const os = computed(() => store.version?.os ?? "");
const isRoot = computed(() => store.version?.isRoot ?? false);
const tunSupported = computed(() => store.version?.tunSupported ?? false);
const transparentModes = computed(() => transparentModeItems(t));
const pacModes = computed(() => pacModeItems(t));
const transparentTypes = computed(() =>
  transparentTypeItems(t, {
    lite: store.lite,
    os: os.value,
    isRoot: isRoot.value,
    tunSupported: tunSupported.value,
  }),
);
const transparentOn = computed(() => form.transparent !== "close");
const usesTproxy = computed(
  () =>
    transparentOn.value &&
    ["tproxy", "redirect"].includes(form.transparentType),
);
const usesTun = computed(
  () =>
    transparentOn.value && form.transparentType === "tun" && tunSupported.value,
);
async function openTunProcesses() {
  const value = await open<string>(
    TunProcessesDialog,
    { value: form.tunExcludeProcesses },
    { width: 520 },
  ).result;
  if (value !== undefined) form.tunExcludeProcesses = value;
}
async function openTunScript() {
  const value = await open<TunRouteScript>(
    TunRouteScriptDialog,
    {
      os: os.value,
      value: {
        shellType: form.tunRouteShellType,
        shellPath: form.tunRouteShellPath,
        setupScript: form.tunSetupScript,
        teardownScript: form.tunTeardownScript,
      },
    },
    { width: 640 },
  ).result;
  if (!value) return;
  form.tunRouteShellType = value.shellType;
  form.tunRouteShellPath = value.shellPath;
  form.tunSetupScript = value.setupScript;
  form.tunTeardownScript = value.teardownScript;
}
async function openWhiteIps() {
  const changed = await open<boolean>(TproxyWhiteIpsDialog, {}, { width: 520 })
    .result;
  if (changed) void loadWhiteIpGroups();
}
async function openLanClients() {
  const changed = await open<boolean>(
    TproxyLanClientsDialog,
    {},
    { width: 680 },
  ).result;
  if (changed) void loadLanClients();
}

// ---- the choices -------------------------------------------------------------

const onOffDefault = computed(() => [
  { value: "default", title: t("setting.options.default") },
  { value: "yes", title: t("setting.options.on") },
  { value: "no", title: t("setting.options.off") },
]);
const logLevels = computed(() =>
  ["trace", "debug", "info", "warn", "error"].map((v) => ({
    value: v,
    title: t(`setting.options.${v}`),
  })),
);
const memoryModes = computed(() => [
  { value: "default", title: t("setting.options.memoryDefault") },
  { value: "balanced", title: t("setting.options.memoryBalanced") },
  { value: "low_memory", title: t("setting.options.memoryLowMemory") },
]);
const memoryModeAdvice = computed(() => {
  switch (form.memoryMode) {
    case "balanced":
      return t("setting.messages.memoryModeBalanced");
    case "low_memory":
      return t("setting.messages.memoryModeLowMemory");
    default:
      return t("setting.messages.memoryModeDefault");
  }
});
const sniffing = computed(() => [
  { value: "disable", title: t("setting.options.off") },
  { value: "http,tls", title: "HTTP + TLS" },
  { value: "http,tls,quic", title: "HTTP + TLS + QUIC" },
]);
const gfwUpdateModes = computed(() => [
  { value: "none", title: t("setting.options.off") },
  { value: "auto_update", title: t("setting.options.updateGfwlistWhenStart") },
  {
    value: "auto_update_at_intervals",
    title: t("setting.options.updateGfwlistAtIntervals"),
  },
]);

const gfwlistInUse = computed(
  () => form.pacMode === "gfwlist" || form.transparent === "gfwlist",
);
const localVersionAhead = computed(
  () =>
    !!localGFWListVersion.value &&
    !!remoteGFWListVersion.value &&
    dayjs(localGFWListVersion.value).isAfter(dayjs(remoteGFWListVersion.value)),
);
const localVersionDisplay = computed(() => {
  if (localGFWListVersion.value) return localGFWListVersion.value;
  if (localGeositeVersion.value)
    return t("gfwList.geosite", { date: localGeositeVersion.value });
  return t("common.none");
});
const positive = (v: unknown) =>
  Number(v) >= 1 || t("configureServer.required");
const autoStartPolicies = computed(() => [
  { value: "default", title: t("autoStart.policies.default") },
  { value: "recover", title: t("autoStart.policies.recover") },
  { value: "always", title: t("autoStart.policies.always") },
  { value: "off", title: t("autoStart.policies.off") },
]);
function intRange(min: number, max: number) {
  return (v: unknown) => {
    if (v === "" || v === null || v === undefined)
      return t("autoStart.rangeError", { min, max });
    const n = Number(v);
    return (
      (Number.isInteger(n) && n >= min && n <= max) ||
      t("autoStart.rangeError", { min, max })
    );
  };
}

// ---- the dialogs -----------------------------------------------------------------

async function openGfwList() {
  const changed = await open<boolean>(
    GfwListDialog,
    { localVersion: localGFWListVersion.value },
    { width: 520 },
  ).result;
  if (changed) settings.load().catch(() => {});
}
async function openGeoAssets() {
  const changed = await open<boolean>(GeoAssetsDialog, {}, { width: 560 })
    .result;
  if (changed) settings.load().catch(() => {});
}
const openDomains = () => open(DomainsExcludedDialog, {}, { width: 520 });
const openRoutingA = () => open(RoutingADialog, {}, { width: 960 });
const openDns = () => open(DnsDialog, {}, { width: 640 });
const openPorts = () => open(PortsDialog, {}, { width: 520 });
const openInbounds = () => open(CustomInboundDialog, {}, { width: 640 });
const openAbout = () => open(AboutDialog, {}, { width: 840 });

async function save() {
  const check = await formRef.value?.validate();
  if (check && !check.valid) return;
  saving.value = true;
  try {
    await settings.save();
    notify.success(t("setting.saved"));
  } catch (err) {
    notify.warning(t("setting.saveFailed", { message: errorText(err) }));
  } finally {
    saving.value = false;
  }
}
defineExpose({
  sync: () => {
    void loadLanClients();
    return settings.load();
  },
});
</script>

<template>
  <v-form ref="formRef" class="settings" @submit.prevent="save">
    <v-skeleton-loader
      v-if="!ready"
      type="list-item-two-line@6"
      class="bg-transparent"
    />
    <template v-else>
      <v-list class="mb-4" bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>
          {{ t("setting.sections.proxy") }}
          <DocsLink section="transparent-proxy" />
        </v-list-subheader>
        <SettingChoice
          v-model="form.transparent"
          :title="t('setting.transparentProxy')"
          :hint="t('setting.messages.transparentProxy')"
          :items="transparentModes"
        />
        <v-expand-transition>
          <SettingChoice
            v-if="transparentOn"
            v-model="form.transparentType"
            :title="t('setting.transparentType')"
            :items="transparentTypes"
          />
        </v-expand-transition>
        <v-expand-transition>
          <SettingRow
            v-if="usesTproxy"
            :title="t('setting.tproxyExcludedInterfaces')"
            :hint="t('setting.messages.tproxyExcludedInterfaces')"
          >
            <v-text-field
              v-model="form.tproxyExcludedInterfaces"
              class="settings__interfaces"
              :aria-label="t('setting.tproxyExcludedInterfaces')"
              :placeholder="t('setting.tproxyExcludedInterfacesPlaceholder')"
              hide-details="auto"
              density="compact"
              dir="ltr"
            />
          </SettingRow>
        </v-expand-transition>
        <v-expand-transition>
          <SettingRow
            v-if="transparentOn && form.transparentType === 'tproxy'"
            :title="t('operations.tproxyWhiteIpGroups')"
            :hint="t('tproxyWhiteIpGroups.messages.0')"
            action
            @click="openWhiteIps"
          >
            <v-chip
              size="small"
              variant="tonal"
              :color="whiteIpGroupsHasOverseas ? 'warning' : undefined"
              class="me-2"
            >
              {{ whiteIpGroupsSummary }}
            </v-chip>
          </SettingRow>
        </v-expand-transition>
        <v-expand-transition>
          <SettingRow
            v-if="usesTproxy"
            :title="t('operations.tproxyLanClients')"
            :hint="t('tproxyLanClients.subtitle')"
            action
            @click="openLanClients"
          >
            <v-chip
              size="small"
              variant="tonal"
              :color="lanClients.mode === 'all' ? undefined : 'primary'"
              class="me-2"
            >
              {{ lanClientsSummary }}
            </v-chip>
          </SettingRow>
        </v-expand-transition>
        <v-expand-transition>
          <div v-if="transparentOn && form.transparentType === 'tproxy'">
            <SettingRow
              :title="t('setting.tproxyDisableBridgeNf')"
              :hint="t('setting.messages.tproxyDisableBridgeNf')"
            >
              <v-switch
                v-model="form.tproxyDisableBridgeNf"
                :aria-label="t('setting.tproxyDisableBridgeNf')"
                hide-details
              />
            </SettingRow>
            <p
              v-if="form.tproxyDisableBridgeNf"
              class="px-4 pb-2 md3-body-small text-on-surface-variant"
            >
              {{ t("setting.messages.tproxyDisableBridgeNf") }}
            </p>
          </div>
        </v-expand-transition>
        <v-expand-transition>
          <div v-if="usesTun">
            <SettingRow
              :title="t('setting.tunAutoRoute')"
              :hint="t('setting.messages.tunAutoRoute')"
            >
              <v-switch
                v-model="form.tunAutoRoute"
                :aria-label="t('setting.tunAutoRoute')"
                hide-details
              />
            </SettingRow>
            <v-expand-transition>
              <SettingRow
                v-if="!form.tunAutoRoute"
                :title="t('operations.configureTunRouteScript')"
                :subtitle="form.tunRouteShellPath"
                action
                @click="openTunScript"
              />
            </v-expand-transition>
            <SettingRow
              :title="t('setting.tunExcludeProcesses')"
              :hint="t('setting.messages.tunExcludeProcesses')"
              action
              @click="openTunProcesses"
            >
              <v-badge
                v-if="form.tunExcludeProcesses"
                :content="
                  form.tunExcludeProcesses.split(',').filter((p) => p).length
                "
                inline
                color="primary"
                class="me-2"
              />
            </SettingRow>
          </div>
        </v-expand-transition>
        <SettingRow v-if="!store.lite" :title="t('setting.ipForwardOn')">
          <v-switch
            v-model="form.ipforward"
            :aria-label="t('setting.ipForwardOn')"
            hide-details
          />
        </SettingRow>
        <SettingRow :title="t('setting.portSharingOn')">
          <v-switch
            v-model="form.portSharing"
            :aria-label="t('setting.portSharingOn')"
            hide-details
          />
        </SettingRow>
      </v-list>

      <v-list class="mb-4" bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>
          {{ t("setting.sections.traffic") }}
          <DocsLink section="routing" />
        </v-list-subheader>
        <SettingChoice
          v-model="form.pacMode"
          :title="t('setting.pacMode')"
          :hint="t('setting.messages.pacMode')"
          :items="pacModes"
        />
        <SettingRow
          :title="t('routingA.title')"
          :subtitle="t('operations.configure')"
          action
          @click="openRoutingA"
        />
        <SettingRow
          :title="t('gfwList.title')"
          :hint="localVersionAhead ? t('setting.messages.gfwlist') : undefined"
          :subtitle="`${t('common.latest')}: ${remoteGFWListVersion || t('common.checkRunning')}  ${t('common.local')}: ${localVersionDisplay}`"
          action
          @click="openGfwList"
        />
        <v-expand-transition>
          <div v-if="gfwlistInUse">
            <SettingChoice
              v-model="form.pacAutoUpdateMode"
              :title="t('setting.autoUpdateGfwlist')"
              :items="gfwUpdateModes"
            />
            <v-expand-transition>
              <SettingRow
                v-if="form.pacAutoUpdateMode === 'auto_update_at_intervals'"
                :title="t('setting.options.updateGfwlistAtIntervals')"
              >
                <v-text-field
                  v-model="form.pacAutoUpdateIntervalHour"
                  class="settings__number"
                  type="number"
                  min="1"
                  :rules="[positive]"
                  :aria-label="t('setting.options.updateGfwlistAtIntervals')"
                  hide-details="auto"
                />
              </SettingRow>
            </v-expand-transition>
          </div>
        </v-expand-transition>
        <SettingRow
          :title="t('geoAssets.title')"
          :subtitle="t('geoAssets.subtitle')"
          action
          @click="openGeoAssets"
        />
      </v-list>

      <v-list class="mb-4" bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>{{ t("nodeProbe.title") }}</v-list-subheader>
        <p class="px-4 pb-2 md3-body-medium text-on-surface-variant">
          {{ t("nodeProbe.hint") }}
        </p>
        <SettingChoice
          v-model="form.nodeProbeMode"
          :title="t('nodeProbe.mode')"
          :items="[
            { value: '', title: t('nodeProbe.server') },
            { value: 'proxy', title: t('nodeProbe.proxy') },
          ]"
        />
        <div v-if="form.nodeProbeMode === 'proxy'" class="px-4 pb-4">
          <v-text-field
            v-model="form.nodeProbeUrl"
            :label="t('nodeProbe.url')"
            :aria-label="t('nodeProbe.url')"
            :hint="t('nodeProbe.urlHint')"
            persistent-hint
            placeholder="https://gstatic.com/generate_204"
            :rules="[probeURLRule]"
            type="url"
            dir="ltr"
            autocomplete="off"
            :spellcheck="false"
          />
        </div>
      </v-list>

      <v-list class="mb-4" bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>{{ t("setting.sections.core") }}</v-list-subheader>
        <SettingChoice
          v-model="form.logLevel"
          :title="t('setting.logLevel')"
          :items="logLevels"
        />
        <SettingChoice
          v-model="form.memoryMode"
          :title="t('setting.memoryMode')"
          :hint="t('setting.messages.memoryMode')"
          :items="memoryModes"
        />
        <p class="px-4 pb-2 md3-body-medium text-on-surface-variant">
          {{ memoryModeAdvice }}
        </p>
        <SettingRow
          :title="t('setting.autoPinSkipCertVerify')"
          :hint="t('setting.messages.autoPinSkipCertVerify')"
        >
          <v-switch
            v-model="form.autoPinSkipCertVerify"
            :aria-label="t('setting.autoPinSkipCertVerify')"
            hide-details
          />
        </SettingRow>
        <SettingChoice
          v-model="form.tcpFastOpen"
          :title="t('setting.tcpFastOpen')"
          :hint="t('setting.messages.tcpFastOpen')"
          :items="onOffDefault"
        />
        <SettingChoice
          v-model="form.inboundSniffing"
          :title="t('setting.inboundSniffing')"
          :hint="t('setting.messages.inboundSniffing')"
          :items="sniffing"
        />
        <v-expand-transition>
          <div v-if="form.inboundSniffing !== 'disable'">
            <SettingRow title="RouteOnly">
              <v-switch
                v-model="form.routeOnly"
                aria-label="RouteOnly"
                hide-details
              />
            </SettingRow>
            <SettingRow
              :title="t('operations.domainsExcluded')"
              :hint="t('domainsExcluded.messages.0')"
              action
              @click="openDomains"
            />
          </div>
        </v-expand-transition>
        <SettingRow :title="t('setting.mux')" :hint="t('setting.messages.mux')">
          <v-switch
            :model-value="form.muxOn === 'yes'"
            :aria-label="t('setting.mux')"
            hide-details
            @update:model-value="(v) => (form.muxOn = v ? 'yes' : 'no')"
          />
        </SettingRow>
        <v-expand-transition>
          <SettingRow
            v-if="form.muxOn === 'yes'"
            :title="t('setting.concurrency')"
          >
            <v-text-field
              v-model="form.mux"
              class="settings__number"
              type="number"
              min="1"
              max="1024"
              :rules="[positive]"
              :aria-label="t('setting.concurrency')"
              hide-details="auto"
            />
          </SettingRow>
        </v-expand-transition>
      </v-list>

      <v-list class="mb-4" bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>{{ t("autoStart.title") }}</v-list-subheader>
        <p class="px-4 pb-2 md3-body-medium text-on-surface-variant">
          {{ t("autoStart.hint") }}
        </p>
        <SettingChoice
          v-model="form.autoStartPolicy"
          :title="t('autoStart.policy')"
          :items="autoStartPolicies"
        />
        <v-expand-transition>
          <div v-if="form.autoStartPolicy !== 'off'">
            <SettingRow
              :title="t('autoStart.delay')"
              :hint="t('autoStart.delayHint')"
            >
              <v-text-field
                v-model="form.autoStartDelay"
                class="settings__number"
                type="number"
                min="0"
                max="600"
                :rules="[intRange(0, 600)]"
                :aria-label="t('autoStart.delay')"
                hide-details="auto"
              />
            </SettingRow>
            <SettingRow
              :title="t('autoStart.maxRetries')"
              :hint="t('autoStart.maxRetriesHint')"
            >
              <v-text-field
                v-model="form.autoStartMaxRetries"
                class="settings__number"
                type="number"
                min="0"
                max="20"
                :rules="[intRange(0, 20)]"
                :aria-label="t('autoStart.maxRetries')"
                hide-details="auto"
              />
            </SettingRow>
            <v-expand-transition>
              <div v-if="Number(form.autoStartMaxRetries) > 0">
                <SettingRow
                  :title="t('autoStart.retryInterval')"
                  :hint="t('autoStart.retryIntervalHint')"
                >
                  <v-text-field
                    v-model="form.autoStartRetryInterval"
                    class="settings__number"
                    type="number"
                    min="1"
                    max="300"
                    :rules="[intRange(1, 300)]"
                    :aria-label="t('autoStart.retryInterval')"
                    hide-details="auto"
                  />
                </SettingRow>
                <SettingRow
                  :title="t('autoStart.retryBackoff')"
                  :hint="t('autoStart.retryBackoffHint')"
                >
                  <v-switch
                    v-model="form.autoStartRetryBackoff"
                    :aria-label="t('autoStart.retryBackoff')"
                    hide-details
                  />
                </SettingRow>
              </div>
            </v-expand-transition>
            <SettingRow
              :title="t('autoStart.maxDuration')"
              :hint="t('autoStart.maxDurationHint')"
            >
              <v-text-field
                v-model="form.autoStartMaxDuration"
                class="settings__number"
                type="number"
                min="0"
                max="3600"
                :rules="[intRange(0, 3600)]"
                :aria-label="t('autoStart.maxDuration')"
                hide-details="auto"
              />
            </SettingRow>
          </div>
        </v-expand-transition>
      </v-list>

      <v-list bg-color="surface-container-low" rounded="xl">
        <v-list-subheader>{{ t("setting.sections.more") }}</v-list-subheader>
        <SettingRow
          :title="t('customAddressPort.title')"
          :subtitle="t('customAddressPort.serviceAddress')"
          action
          @click="openPorts"
        />
        <SettingRow
          :title="t('customInbound.title')"
          :hint="t('customInbound.hint')"
          action
          @click="openInbounds"
        />
        <SettingRow
          :title="t('dns.title')"
          :subtitle="t('dns.colServer')"
          action
          @click="openDns"
        />
        <SettingRow
          :title="t('common.about')"
          :subtitle="t('about.intro')"
          action
          @click="openAbout"
        />
      </v-list>
    </template>
    <v-sheet
      color="surface-container"
      class="settings__save pa-4"
      :class="{ 'settings__save--compact': compact }"
    >
      <div class="settings__save-content d-flex justify-end">
        <v-btn
          color="primary"
          variant="flat"
          :loading="saving"
          :disabled="!ready"
          type="submit"
        >
          {{ t("operations.saveApply") }}
        </v-btn>
      </div>
    </v-sheet>
  </v-form>
</template>

<style scoped>
.settings {
  padding-bottom: 88px;
}
.settings__number {
  width: 96px;
}
.settings__interfaces {
  width: 200px;
}
.settings__save {
  position: fixed;
  left: var(--v-layout-left, 0px);
  right: var(--v-layout-right, 0px);
  bottom: var(--v-layout-bottom, 0px);
  z-index: 2;
}
.settings__save--compact {
  bottom: max(80px, var(--v-layout-bottom, 0px));
}
.settings__save-content {
  max-width: 1040px;
  margin-inline: auto;
  padding-inline: 8px;
}
@media (max-width: 599px) {
  .settings__interfaces {
    width: 112px;
  }
}
</style>
