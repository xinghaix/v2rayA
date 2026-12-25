<script setup lang="ts">
// The node editor: a protocol choice, the form of the chosen protocol,
// save as a share link. `which` names the node to edit (its link is
// loaded first); null creates one. `readonly` shows a subscription's node.
// The dialog resolves true after a save.
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { mdiShieldRefreshOutline } from "@mdi/js";
import { postCertPinRefresh, type PostCertPinRefreshBody } from "@/api";
import type { Which } from "@/api/types";
import { errorText } from "@/api/errors";
import { useNotify } from "@/composables/useNotify";
import {
  createEditor,
  modelKey,
  protocolLabels,
  protocols,
  type Protocol,
} from "./editor";
import VmessForm from "./forms/VmessForm.vue";
import VlessForm from "./forms/VlessForm.vue";
import WireguardForm from "./forms/WireguardForm.vue";
import SsForm from "./forms/SsForm.vue";
import TrojanForm from "./forms/TrojanForm.vue";
import JuicityForm from "./forms/JuicityForm.vue";
import TuicForm from "./forms/TuicForm.vue";
import Hysteria2Form from "./forms/Hysteria2Form.vue";
import HttpForm from "./forms/HttpForm.vue";
import Socks5Form from "./forms/Socks5Form.vue";
import AnytlsForm from "./forms/AnytlsForm.vue";

const props = withDefaults(
  defineProps<{
    which?: Which | null;
    readonly?: boolean;
    autoPinnedCert?: string;
    skipCertVerify?: boolean;
  }>(),
  {
    which: null,
    readonly: false,
    autoPinnedCert: "",
    skipCertVerify: false,
  },
);
const emit = defineEmits<{ close: [saved?: boolean] }>();
defineOptions({ name: "ServerDialog" });
const { t } = useI18n();
const notify = useNotify();

// protocol → its form; a form file is one tab and nothing else
const forms: Record<Protocol, unknown> = {
  vmess: VmessForm,
  vless: VlessForm,
  wireguard: WireguardForm,
  ss: SsForm,
  trojan: TrojanForm,
  juicity: JuicityForm,
  tuic: TuicForm,
  hysteria2: Hysteria2Form,
  http: HttpForm,
  socks5: Socks5Form,
  anytls: AnytlsForm,
};

const editor = createEditor(props.which);
const { models, protocol } = editor;
const form = ref<{ validate(): Promise<{ valid: boolean }> } | null>(null);
const loading = ref(props.which !== null);
const saving = ref(false);
const probingCert = ref(false);
const refreshed = ref(false);
const displayedAutoPin = ref(props.autoPinnedCert);
const activeForm = computed(() => forms[protocol.value]);
const activeKey = computed(() => modelKey(protocol.value));

const canFetchCertPin = computed(() => {
  switch (protocol.value) {
    case "trojan":
    case "anytls":
    case "hysteria2":
    case "tuic":
    case "juicity":
      return true;
    case "vless":
    case "vmess":
      return models.v2ray.tls === "tls";
    default:
      return false;
  }
});

function buildProbeBody(): PostCertPinRefreshBody | null {
  switch (protocol.value) {
    case "trojan": {
      const m = models.trojan;
      const port = parseInt(String(m.port), 10);
      if (!m.server.trim() || !port) return null;
      return {
        protocol: "trojan",
        network: "tcp",
        address: m.server.trim(),
        port,
        sni: m.peer.trim() || m.server.trim(),
      };
    }
    case "vless":
    case "vmess": {
      const m = models.v2ray;
      const port = parseInt(String(m.port), 10);
      if (m.tls !== "tls" || !m.add.trim() || !port) return null;
      return {
        protocol: protocol.value,
        network: "tcp",
        address: m.add.trim(),
        port,
        sni: m.sni.trim() || m.host.trim() || m.add.trim(),
        alpn: m.alpn.trim(),
      };
    }
    case "anytls": {
      const m = models.anytls;
      const port = parseInt(String(m.port), 10);
      if (!m.host.trim() || !port) return null;
      return {
        protocol: "anytls",
        network: "tcp",
        address: m.host.trim(),
        port,
        sni: m.sni.trim() || m.host.trim(),
      };
    }
    case "hysteria2": {
      const m = models.hysteria2;
      const port = parseInt(String(m.port), 10);
      if (!m.server.trim() || !port) return null;
      return {
        protocol: "hysteria2",
        network: "quic",
        address: m.server.trim(),
        port,
        sni: m.sni.trim() || m.server.trim(),
        obfs: m.obfs === "salamander" ? "salamander" : "",
        obfsPassword: m.obfs === "salamander" ? m.obfsPassword : "",
      };
    }
    case "tuic": {
      const m = models.tuic;
      const port = parseInt(String(m.port), 10);
      if (!m.server.trim() || !port) return null;
      return {
        protocol: "tuic",
        network: "quic",
        address: m.server.trim(),
        port,
        sni: m.disableSni ? "" : m.sni.trim() || m.server.trim(),
        alpn: m.alpn.trim() || "h3",
      };
    }
    case "juicity": {
      const m = models.juicity;
      const port = parseInt(String(m.port), 10);
      if (!m.server.trim() || !port) return null;
      return {
        protocol: "juicity",
        network: "quic",
        address: m.server.trim(),
        port,
        sni: m.sni.trim() || m.server.trim(),
      };
    }
    default:
      return null;
  }
}

async function fetchCertPin() {
  if (probingCert.value) return;
  if (props.readonly && props.which) {
    probingCert.value = true;
    try {
      const res = await postCertPinRefresh({ which: props.which });
      displayedAutoPin.value = res.certPin.systemValid
        ? ""
        : res.certPin.sha256;
      refreshed.value = true;
      if (res.certPin.systemValid) {
        notify.success(t("certPin.refreshedSystemValid"));
      } else {
        notify.success(
          t("certPin.refreshedPinned", {
            sha256: res.certPin.sha256.slice(0, 16),
          }),
        );
      }
    } catch (err) {
      notify.warning(t("certPin.refreshFailed", { message: errorText(err) }));
    } finally {
      probingCert.value = false;
    }
    return;
  }

  const body = buildProbeBody();
  if (!body) {
    notify.warning(t("certPin.addressPortRequired"));
    return;
  }
  probingCert.value = true;
  try {
    const res = await postCertPinRefresh(body);
    const pin = res.certPin.sha256;
    if (protocol.value === "juicity") {
      models.juicity.pinnedCertchainSha256 = pin;
    } else if (protocol.value === "trojan") {
      models.trojan.pinnedPeerCertSha256 = pin;
    } else if (protocol.value === "vless" || protocol.value === "vmess") {
      models.v2ray.pinnedPeerCertSha256 = pin;
    } else if (protocol.value === "anytls") {
      models.anytls.pinnedPeerCertSha256 = pin;
    } else if (protocol.value === "hysteria2") {
      models.hysteria2.pinnedPeerCertSha256 = pin;
    } else if (protocol.value === "tuic") {
      models.tuic.pinnedPeerCertSha256 = pin;
    }
    if (res.certPin.systemValid) {
      notify.success(t("certPin.fetchedSystemValid"));
    } else {
      notify.success(t("certPin.fetchedPinned"));
    }
  } catch (err) {
    notify.warning(t("certPin.refreshFailed", { message: errorText(err) }));
  } finally {
    probingCert.value = false;
  }
}

function closeDialog() {
  emit("close", refreshed.value ? true : undefined);
}

onMounted(async () => {
  // a node that could not be loaded must not be saved over from the
  // defaults, so the dialog closes with the error
  try {
    if (!(await editor.load())) {
      notify.error(t("sharing.failed", { message: t("common.fail") }));
      emit("close");
    }
  } catch (err) {
    notify.error(t("sharing.failed", { message: errorText(err) }));
    emit("close");
  } finally {
    loading.value = false;
  }
});

async function save() {
  if (saving.value) return;
  const check = await form.value?.validate();
  if (check && !check.valid) return;
  saving.value = true;
  try {
    await editor.save();
    notify.success(t("server.saved"));
    emit("close", true);
  } catch (err) {
    notify.error(t("server.saveFailed", { message: errorText(err) }));
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <v-card class="server-editor">
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{
          t(
            readonly
              ? "configureServer.titleReadonly"
              : "configureServer.title",
          )
        }}
      </v-card-title>
    </v-card-item>
    <v-card-text class="px-6 pb-0">
      <v-select
        v-model="protocol"
        :items="protocols.map((p) => ({ value: p, title: protocolLabels[p] }))"
        :label="t('server.protocol')"
        :readonly="readonly"
        hide-details
      />
    </v-card-text>
    <v-card-text class="px-6 server-editor__body">
      <v-sheet
        v-if="readonly && (displayedAutoPin || skipCertVerify)"
        color="surface-container-high"
        rounded="lg"
        class="px-4 py-3 mb-4"
      >
        <div class="d-flex align-center justify-space-between ga-2 flex-wrap">
          <div class="server-editor__pin-meta">
            <div class="md3-label-large">
              {{
                t(
                  displayedAutoPin
                    ? "certPin.autoPinnedLabel"
                    : "certPin.autoPinPending",
                )
              }}
            </div>
            <div
              v-if="displayedAutoPin"
              class="md3-body-small text-on-surface-variant server-editor__pin-hash"
              dir="ltr"
            >
              {{ displayedAutoPin }}
            </div>
          </div>
          <v-btn
            v-if="skipCertVerify && which"
            size="small"
            variant="tonal"
            color="primary"
            :prepend-icon="mdiShieldRefreshOutline"
            :loading="probingCert"
            @click="fetchCertPin"
          >
            {{ t("proxies.refreshCertPin") }}
          </v-btn>
        </div>
      </v-sheet>
      <v-skeleton-loader v-if="loading" type="list-item-two-line@3" />
      <v-form v-else ref="form" :readonly="readonly" @submit.prevent="save">
        <component
          :is="activeForm"
          :key="protocol"
          v-model="models[activeKey]"
          :readonly="readonly"
        />
      </v-form>
    </v-card-text>
    <v-card-actions class="px-6 pb-4 flex-wrap ga-2">
      <v-btn
        v-if="!readonly && canFetchCertPin"
        variant="tonal"
        :prepend-icon="mdiShieldRefreshOutline"
        :loading="probingCert"
        :disabled="loading || saving"
        @click="fetchCertPin"
      >
        {{ t("certPin.fetchAction") }}
      </v-btn>
      <v-spacer />
      <v-btn variant="text" @click="closeDialog">
        {{ t(readonly ? "operations.confirm" : "operations.cancel") }}
      </v-btn>
      <v-btn
        v-if="!readonly"
        variant="flat"
        color="primary"
        :loading="saving"
        :disabled="loading"
        @click="save"
      >
        {{ t("operations.saveApply") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.server-editor__body {
  max-height: min(70vh, 640px);
  overflow-y: auto;
}
.server-editor__pin-meta {
  min-width: 0;
  flex: 1 1 200px;
}
.server-editor__pin-hash {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  word-break: break-all;
}
</style>
