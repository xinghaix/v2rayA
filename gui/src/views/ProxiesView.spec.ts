// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { VCheckboxBtn } from "vuetify/components";
import type * as Api from "@/api";
import type * as Download from "@/lib/download";
import { getSharingAddress, getTouch, putOutboundConnections } from "@/api";
import { copyText } from "@/lib/clipboard";
import { saveText } from "@/lib/download";
import { mountWithApp } from "@/test/mount";
import { useAppStore } from "@/stores/app";
import { dialogState, closeAllDialogs } from "@/composables/useDialog";
import DialogHost from "@/components/hosts/DialogHost.vue";
import ImportDialog from "@/dialogs/Import.vue";
import ServerDialog from "@/dialogs/Server/index.vue";
import ProxiesView from "./ProxiesView.vue";
import NodeCard from "./proxies/NodeCard.vue";
import NodeListItem from "./proxies/NodeListItem.vue";
import { fixture } from "./proxies/fixture";
import dayjs from "dayjs";
import utc from "dayjs/plugin/utc";
import timezone from "dayjs/plugin/timezone";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getTouch: vi.fn(),
  putOutboundConnections: vi.fn(),
  getSharingAddress: vi.fn(),
}));
vi.mock("@/lib/download", async (original) => ({
  ...(await original<typeof Download>()),
  saveText: vi.fn(),
}));
vi.mock("@/lib/clipboard", () => ({ copyText: vi.fn() }));
dayjs.extend(utc);
dayjs.extend(timezone);
let wrapper: VueWrapper;
const originalWidth = window.innerWidth;
/** phones the batch bar collapses into a single menu */
function asPhone() {
  window.innerWidth = 500;
  window.dispatchEvent(new Event("resize"));
}
const button = (text: string) =>
  wrapper
    .findAll("button, .v-chip")
    .find((b) => b.text() === text || b.attributes("aria-label") === text)!;
/** menus render in the body, so their entries are found there */
const listItem = (text: string) =>
  [...document.body.querySelectorAll<HTMLElement>(".v-list-item")].find(
    (item) => item.textContent?.trim() === text,
  )!;
beforeEach(async () => {
  localStorage.clear();
  vi.clearAllMocks();
  vi.mocked(getTouch).mockImplementation(async () => fixture());
  vi.mocked(putOutboundConnections).mockResolvedValue(fixture());
  wrapper = mountWithApp(ProxiesView);
  useAppStore().outboundName = "media";
  await flushPromises();
});
afterEach(() => {
  wrapper.unmount();
  vi.unstubAllGlobals();
  window.innerWidth = originalWidth;
  window.dispatchEvent(new Event("resize"));
  closeAllDialogs();
});

describe("unified proxies page", () => {
  test("shows node cards, switches to a real list and remembers it", async () => {
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);
    await button("List").trigger("click");
    await flushPromises();
    expect(wrapper.get(".proxies__list").classes()).toContain("v-list");
    expect(wrapper.findAllComponents(NodeListItem)).toHaveLength(4);
    expect(wrapper.findComponent(NodeCard).exists()).toBe(false);
    expect(localStorage.getItem("proxiesView")).toBe("list");
    wrapper.unmount();
    wrapper = mountWithApp(ProxiesView);
    await flushPromises();
    expect(wrapper.findAllComponents(NodeListItem)).toHaveLength(4);
    await button("Cards").trigger("click");
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);
  });
  test("select-all selects listed rows only, shows partial state and never toggles membership", async () => {
    await button("List").trigger("click");
    const all = wrapper.get(".proxies__batch").getComponent(VCheckboxBtn);
    await all.get("input").setValue(true);
    expect(wrapper.get(".proxies__batch").text()).toContain("4 selected");
    expect(button("Delete").attributes("disabled")).toBeDefined();
    const first = wrapper
      .findAllComponents(NodeListItem)[0]
      .getComponent(VCheckboxBtn);
    await first.get("input").setValue(false);
    expect(all.props("indeterminate")).toBe(true);
    expect(wrapper.get(".proxies__batch").text()).toContain("3 selected");
    expect(putOutboundConnections).not.toHaveBeenCalled();
    await wrapper.get(".proxies__search input").setValue("South");
    await all.get("input").setValue(true);
    expect(wrapper.get(".proxies__batch").text()).toContain("1 selected");
    expect(button("Delete").attributes("disabled")).toBeUndefined();
    await all.get("input").setValue(false);
    expect(wrapper.get(".proxies__batch").text()).toContain("none selected");
  });
  test("toolbar buttons open their dialogs", async () => {
    const dialogs = mountWithApp(DialogHost);
    try {
      await button("New node").trigger("click");
      await vi.dynamicImportSettled();
      await flushPromises();
      expect(dialogs.findComponent(ServerDialog).exists()).toBe(true);
      expect(dialogState.stack.at(-1)?.props).toEqual({ which: null });
      closeAllDialogs();
      await flushPromises();
      await button("Import").trigger("click");
      await vi.dynamicImportSettled();
      await flushPromises();
      expect(dialogs.findComponent(ImportDialog).exists()).toBe(true);
    } finally {
      dialogs.unmount();
    }
  });
  test("Ctrl+A selects every listed node in the list view and Escape clears", async () => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "a", ctrlKey: true }),
    );
    await flushPromises();
    expect(wrapper.get(".proxies__batch").text()).toContain("none selected");
    await button("List").trigger("click");
    await flushPromises();
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "a", ctrlKey: true }),
    );
    await flushPromises();
    expect(wrapper.get(".proxies__batch").text()).toContain("4 selected");
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    await flushPromises();
    expect(wrapper.get(".proxies__batch").text()).toContain("none selected");
  });
  test("clicking a card or a list row changes no membership", async () => {
    const card = wrapper.findAllComponents(NodeCard)[0];
    await card.get(".node-card").trigger("click");
    await card.get(".node-card").trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(putOutboundConnections).not.toHaveBeenCalled();
    await button("List").trigger("click");
    await flushPromises();
    await wrapper.findAllComponents(NodeListItem)[0].trigger("click");
    await flushPromises();
    expect(putOutboundConnections).not.toHaveBeenCalled();
  });
  test("cards are checkable and the batch bar exports to the clipboard or a file", async () => {
    vi.mocked(getSharingAddress).mockResolvedValue({
      sharingAddress: "vmess://north",
    });
    const card = wrapper.findAllComponents(NodeCard)[0];
    await card.getComponent(VCheckboxBtn).get("input").setValue(true);
    expect(wrapper.get(".proxies__batch").text()).toContain("1 selected");
    await button("Export").trigger("click");
    await flushPromises();
    await listItem("Export to clipboard").dispatchEvent(
      new MouseEvent("click", { bubbles: true }),
    );
    await flushPromises();
    expect(copyText).toHaveBeenCalledWith("vmess://north");
    await button("Export").trigger("click");
    await flushPromises();
    await listItem("Export to TXT file").dispatchEvent(
      new MouseEvent("click", { bubbles: true }),
    );
    await flushPromises();
    expect(saveText).toHaveBeenCalledWith(
      expect.stringMatching(
        /^export-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.txt$/,
      ),
      "vmess://north",
    );
  });
  test("on a phone the batch bar folds everything but the test button", async () => {
    wrapper.unmount();
    asPhone();
    wrapper = mountWithApp(ProxiesView);
    useAppStore().outboundName = "media";
    await flushPromises();
    const bar = wrapper.get(".proxies__batch");
    await wrapper
      .findAllComponents(NodeCard)[0]
      .getComponent(VCheckboxBtn)
      .get("input")
      .setValue(true);
    expect(bar.text()).toContain("Test latency");
    expect(bar.text()).toContain("More actions");
    expect(bar.text()).not.toContain("Delete");
    expect(bar.text()).not.toContain("Export");
    await bar
      .findAll("button")
      .find((b) => b.text() === "More actions")!
      .trigger("click");
    await flushPromises();
    // on a phone the groups sit under headings instead of submenus
    const headings = [
      ...document.body.querySelectorAll<HTMLElement>(".v-list-subheader"),
    ].map((h) => h.textContent?.trim());
    expect(headings).toEqual(["Add to proxy group", "Remove from proxy group"]);
    expect(listItem("PROXY")).toBeTruthy();
    expect(listItem("Delete")).toBeTruthy();
    expect(listItem("Export to clipboard")).toBeTruthy();
    expect(listItem("Export to TXT file")).toBeTruthy();
  });
  test("the node menu adds the node to the group picked from its submenu", async () => {
    const card = wrapper.findAllComponents(NodeCard)[0];
    await card.get(".node-menu").trigger("click");
    await flushPromises();
    await listItem("Add to proxy group").dispatchEvent(
      new MouseEvent("click", { bubbles: true }),
    );
    await flushPromises();
    await listItem("PROXY").dispatchEvent(
      new MouseEvent("click", { bubbles: true }),
    );
    await flushPromises();
    expect(putOutboundConnections).toHaveBeenCalledWith({
      outbound: "proxy",
      touches: [
        { id: 1, _type: "subscriptionServer", sub: 1, outbound: "proxy" },
        { id: 1, _type: "server", sub: 0, outbound: "proxy" },
      ],
    });
  });
  test("singleton node menu opens immediately when switching between cards and closes on Escape", async () => {
    const cards = wrapper.findAllComponents(NodeCard);
    await cards[0].get(".node-menu").trigger("click");
    await flushPromises();
    expect(listItem("Test latency")).toBeTruthy();

    // Pressing Escape closes the singleton menu cleanly.
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    await flushPromises();
    expect(wrapper.findComponent({ name: "NodeMenu" }).props("modelValue")).toBe(
      false,
    );

    // Clicking another row's menu button opens for that row on the very first click.
    await cards[1].get(".node-menu").trigger("click");
    await flushPromises();
    expect(wrapper.findComponent({ name: "NodeMenu" }).props("modelValue")).toBe(
      true,
    );
    expect(listItem("Test latency")).toBeTruthy();
    expect(listItem("Delete")).toBeTruthy();
  });
  test("mounts a long list a page at a time while select-all covers every listed node", async () => {
    const response = fixture();
    const feed = response.touch.subscriptions[0];
    feed.servers = Array.from({ length: 150 }, (_, i) => ({
      ...feed.servers[0],
      id: i + 1,
      name: `Node ${i}`,
      address: `node-${i}.example:443`,
    }));
    // the sentinel's observer reports only when the test says it scrolled into view
    let report: (visible: boolean) => void = () => {};
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        constructor(private callback: IntersectionObserverCallback) {}
        observe(el: Element) {
          if (!el.classList.contains("proxies__more")) return;
          report = (visible) =>
            this.callback(
              [{ isIntersecting: visible } as IntersectionObserverEntry],
              this as unknown as IntersectionObserver,
            );
        }
        unobserve() {}
        disconnect() {}
      },
    );
    wrapper.unmount();
    vi.mocked(getTouch).mockImplementation(async () =>
      structuredClone(response),
    );
    wrapper = mountWithApp(ProxiesView);
    await flushPromises();
    const cards = () => wrapper.findAllComponents(NodeCard).length;
    expect(cards()).toBe(60);
    report(false);
    await flushPromises();
    expect(cards()).toBe(60);
    const all = wrapper.get(".proxies__batch").getComponent(VCheckboxBtn);
    await all.get("input").setValue(true);
    expect(wrapper.get(".proxies__batch").text()).toContain("153 selected");
    expect(all.props("indeterminate")).toBe(false);
    report(true);
    await flushPromises();
    expect(cards()).toBe(120);
    expect(
      wrapper
        .findAllComponents(NodeCard)
        .every((card) => card.props("checked")),
    ).toBe(true);
    report(true);
    await flushPromises();
    expect(cards()).toBe(153);
    expect(wrapper.find(".proxies__more").exists()).toBe(false);
    await wrapper.get(".proxies__search input").setValue("node");
    await flushPromises();
    expect(cards()).toBe(60);
    expect(wrapper.find(".proxies__more").exists()).toBe(true);
  }, 15_000);
  test("a short list mounts whole, with no sentinel", () => {
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);
    expect(wrapper.find(".proxies__more").exists()).toBe(false);
  });
  test("keeps a failed load distinct from empty results and retries", async () => {
    wrapper.unmount();
    vi.mocked(getTouch).mockRejectedValueOnce(new Error("backend unavailable"));
    wrapper = mountWithApp(ProxiesView);
    await flushPromises();
    expect(wrapper.get('[role="alert"]').text()).toContain(
      "backend unavailable",
    );
    expect(wrapper.findComponent(NodeCard).exists()).toBe(false);
    await wrapper.get('[role="alert"] button').trigger("click");
    await flushPromises();
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);
    expect(wrapper.find('[role="alert"]').exists()).toBe(false);
  });
  test("renders a multi-select proxy group filter instead of OutboundMenu without switching active outbound", async () => {
    const data = fixture();
    data.touch.connectedServer!.push({
      id: 1,
      _type: "server",
      outbound: "proxy",
    });
    vi.mocked(getTouch).mockResolvedValueOnce(data);
    wrapper.unmount();
    wrapper = mountWithApp(ProxiesView);
    useAppStore().setOutbounds(["proxy", "media", "other"]);
    useAppStore().outboundName = "media";
    await flushPromises();

    const select = wrapper
      .findAllComponents({ name: "VSelect" })
      .find((c) => c.classes().includes("proxies__group-filter"))!;
    expect(select.props("multiple")).toBe(true);
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);

    select.vm.$emit("update:modelValue", ["media"]);
    await flushPromises();
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(2);
    expect(wrapper.get("h2").text()).toContain("2 / 4");

    // Multi-select union deduplicates North (in both proxy and media).
    select.vm.$emit("update:modelValue", ["proxy", "media"]);
    await flushPromises();
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(3);
    expect(wrapper.get("h2").text()).toContain("3 / 4");
    expect(useAppStore().outboundName).toBe("media");

    // Clearing restores all nodes.
    select.vm.$emit("update:modelValue", []);
    await flushPromises();
    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(4);
  });

  test("hides disabled subscription nodes and displays a notice linking to Subscriptions", async () => {
    const data = fixture();
    data.touch.subscriptions[1].disabled = true;
    vi.mocked(getTouch).mockResolvedValueOnce(data);
    wrapper.unmount();
    wrapper = mountWithApp(ProxiesView);
    await flushPromises();

    expect(wrapper.findAllComponents(NodeCard)).toHaveLength(3);
    const notice = wrapper.get(".proxies__disabled-notice");
    expect(notice.text()).toContain("1 disabled subscription");
    await notice.get("button").trigger("click");
    expect(useAppStore().view).toBe("subscriptions");
  });

  test("renders an Isolated chip with reason tooltip in both card and list views", async () => {
    const reason = 'unsupported REALITY transport "ws"';
    const data = fixture();
    data.touch.servers[0].isolatedReason = reason;
    vi.mocked(getTouch).mockResolvedValueOnce(data);
    wrapper.unmount();
    wrapper = mountWithApp(ProxiesView);
    await flushPromises();

    const cards = wrapper.findAllComponents(NodeCard);
    const cardChip = cards[0]
      .findAll(".v-chip")
      .find((c) => c.text() === "Isolated");
    expect(cardChip?.exists()).toBe(true);
    expect(cardChip?.attributes("title")).toBe(reason);
    expect(
      cards[1].findAll(".v-chip").find((c) => c.text() === "Isolated"),
    ).toBeUndefined();

    // Switch to list view and verify the Isolated chip also renders with reason tooltip.
    await wrapper.get('button[value="list"]').trigger("click");
    await flushPromises();
    const listChips = wrapper
      .findAll(".node-list-item .v-chip")
      .filter((c) => c.text() === "Isolated");
    expect(listChips).toHaveLength(1);
    expect(listChips[0].attributes("title")).toBe(reason);
  });
});
