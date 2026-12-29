// @vitest-environment happy-dom
import { afterEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { VSelect } from "vuetify/components";
import type * as Api from "@/api";
import { getOutbound, putOutbound } from "@/api";
import { mountWithApp } from "@/test/mount";
import OutboundGroup from "./OutboundGroup.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getOutbound: vi.fn(),
  putOutbound: vi.fn(),
}));

let wrapper: VueWrapper;
afterEach(() => wrapper?.unmount());

test.each(["leastping", "leastload", "roundrobin", "random"])(
  "saves and restores the native %s strategy",
  async (strategy) => {
    vi.clearAllMocks();
    const setting = {
      probeURL: "https://www.gstatic.com/generate_204",
      probeInterval: "60s",
      type: "leastping",
    };
    vi.mocked(getOutbound).mockResolvedValue({ setting });
    vi.mocked(putOutbound).mockResolvedValue(undefined);
    wrapper = mountWithApp(OutboundGroup, { props: { outbound: "proxy" } });
    await flushPromises();
    const select = wrapper.getComponent(VSelect);
    expect(select.props("items")).toEqual(
      expect.arrayContaining([expect.objectContaining({ value: strategy })]),
    );
    select.vm.$emit("update:modelValue", strategy);
    await wrapper
      .findAll("button")
      .find((button) => button.text() === "Save")!
      .trigger("click");
    await flushPromises();
    expect(putOutbound).toHaveBeenCalledWith({
      outbound: "proxy",
      setting: { ...setting, type: strategy },
    });
    expect(wrapper.emitted("close")).toEqual([[true]]);

    wrapper.unmount();
    vi.mocked(getOutbound).mockResolvedValue({
      setting: { ...setting, type: strategy },
    });
    wrapper = mountWithApp(OutboundGroup, { props: { outbound: "proxy" } });
    await flushPromises();
    expect(wrapper.getComponent(VSelect).props("modelValue")).toBe(strategy);
  },
);

test("configures Sticky Least Ping with defaults, explicit zeroes, reset, and validation", async () => {
  vi.clearAllMocks();
  const baseSetting = {
    probeURL: "https://www.gstatic.com/generate_204",
    probeInterval: "60s",
    type: "leastping",
  };
  vi.mocked(getOutbound).mockResolvedValue({
    setting: baseSetting,
    members: [
      {
        link: "socks5://jp1",
        name: "JP-01",
        address: "1.1.1.1:443",
        net: "socks",
      },
      {
        link: "socks5://jp2",
        name: "JP-02",
        address: "2.2.2.2:443",
        net: "socks",
      },
    ],
  });
  vi.mocked(putOutbound).mockResolvedValue(undefined);
  wrapper = mountWithApp(OutboundGroup, { props: { outbound: "proxy" } });
  await flushPromises();

  const typeSelect = wrapper.findAllComponents(VSelect)[0];
  expect(typeSelect.props("items")).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ value: "stickyleastping" }),
      expect.objectContaining({ value: "stickyfailover" }),
    ]),
  );

  // Switch to Sticky Least Ping -> custom panel auto-expands with recommended defaults.
  typeSelect.vm.$emit("update:modelValue", "stickyleastping");
  await flushPromises();
  expect(wrapper.text()).toContain("10 min");
  expect(wrapper.text()).toContain("30 ms");
  expect(wrapper.text()).toContain("Recommended");
  const panel = wrapper.get("#outbound-sticky-parameters");
  expect(panel.isVisible()).toBe(true);

  // Edit probe URL + set explicit zero tolerance & dwell, plus invalid value check.
  const panelInputs = panel.findAll('input[inputmode="numeric"]');
  await panelInputs[0].setValue("0");
  await panelInputs[1].setValue("2");
  await panelInputs[2].setValue("0");
  await flushPromises();
  expect(wrapper.text()).toContain("Reset to recommended");

  // Invalid out-of-range value blocks save and re-expands collapsed panel.
  await panelInputs[1].setValue("99");
  await wrapper
    .findAll("button")
    .find((b) => b.text().includes("Custom settings"))!
    .trigger("click");
  await flushPromises();
  expect(panel.isVisible()).toBe(false);

  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Save")!
    .trigger("click");
  await flushPromises();
  expect(putOutbound).not.toHaveBeenCalled();
  expect(panel.isVisible()).toBe(true);

  // Fix consecutiveWins back to 2 and save explicit zeroes.
  await panelInputs[1].setValue("2");
  await flushPromises();
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Save")!
    .trigger("click");
  await flushPromises();
  expect(putOutbound).toHaveBeenCalledWith({
    outbound: "proxy",
    setting: {
      ...baseSetting,
      type: "stickyleastping",
      stickyLeastPing: {
        toleranceMs: 0,
        consecutiveWins: 2,
        minDwellMinutes: 0,
      },
    },
  });

  // Reopen with explicit zeroes and verify reset restores strategy fields without changing probeURL.
  wrapper.unmount();
  vi.mocked(getOutbound).mockResolvedValue({
    setting: {
      probeURL: "https://example.com/204",
      probeInterval: "45s",
      type: "stickyleastping",
      stickyLeastPing: {
        toleranceMs: 0,
        consecutiveWins: 2,
        minDwellMinutes: 0,
      },
    },
  });
  wrapper = mountWithApp(OutboundGroup, { props: { outbound: "proxy" } });
  await flushPromises();
  const reopenedInputs = wrapper
    .get("#outbound-sticky-parameters")
    .findAll('input[inputmode="numeric"]');
  expect((reopenedInputs[0].element as HTMLInputElement).value).toBe("0");
  expect((reopenedInputs[1].element as HTMLInputElement).value).toBe("2");
  expect((reopenedInputs[2].element as HTMLInputElement).value).toBe("0");

  await wrapper
    .findAll("button")
    .find((b) => b.text().includes("Reset to recommended"))!
    .trigger("click");
  await flushPromises();
  expect((reopenedInputs[0].element as HTMLInputElement).value).toBe("30");
  expect((reopenedInputs[1].element as HTMLInputElement).value).toBe("3");
  expect((reopenedInputs[2].element as HTMLInputElement).value).toBe("10");
  // Probe URL & interval untouched by Reset to recommended.
  expect((wrapper.findAll("input")[0].element as HTMLInputElement).value).toBe(
    "https://example.com/204",
  );
  expect((wrapper.findAll("input")[1].element as HTMLInputElement).value).toBe(
    "45s",
  );
});

test("configures Sticky Failover with independent auto/manual recovery policies and faster threshold", async () => {
  vi.clearAllMocks();
  vi.mocked(getOutbound).mockResolvedValue({
    setting: {
      probeURL: "https://www.gstatic.com/generate_204",
      probeInterval: "60s",
      type: "stickyfailover",
    },
    members: [
      {
        link: "socks5://jp1",
        name: "JP-01",
        address: "1.1.1.1:443",
        net: "socks",
      },
      {
        link: "socks5://jp2",
        name: "JP-02",
        address: "2.2.2.2:443",
        net: "socks",
      },
    ],
  });
  vi.mocked(putOutbound).mockResolvedValue(undefined);
  wrapper = mountWithApp(OutboundGroup, { props: { outbound: "jp" } });
  await flushPromises();

  // Default: auto preferred -> recovery mode is "keep".
  const selects = () => wrapper.findAllComponents(VSelect);
  expect(selects()[1].props("modelValue")).toBe("");
  expect(selects()[2].props("modelValue")).toBe("keep");

  // Customize auto recovery to "faster" with 45ms advantage.
  selects()[2].vm.$emit("update:modelValue", "faster");
  await flushPromises();
  // Numeric fields inside the sticky panel:
  // [consecutiveFailures, consecutiveSuccesses, minDwellMinutes, latencyAdvantageMs]
  const numInputs = () =>
    wrapper
      .get("#outbound-sticky-parameters")
      .findAll('input[inputmode="numeric"]');
  await numInputs()[0].setValue("4");
  await numInputs()[1].setValue("6");
  await numInputs()[2].setValue("15");
  await numInputs()[3].setValue("45");
  await flushPromises();

  // Switch preferred node to JP-02 -> manual recovery defaults independently to "return" (5/10).
  selects()[1].vm.$emit("update:modelValue", "socks5://jp2");
  await flushPromises();
  expect(selects()[2].props("modelValue")).toBe("return");
  expect((numInputs()[1].element as HTMLInputElement).value).toBe("5");
  expect((numInputs()[2].element as HTMLInputElement).value).toBe("10");

  // Switch back to auto -> remembers autoRecovery ("faster" / 6 / 15 / 45).
  selects()[1].vm.$emit("update:modelValue", "");
  await flushPromises();
  expect(selects()[2].props("modelValue")).toBe("faster");
  expect((numInputs()[1].element as HTMLInputElement).value).toBe("6");
  expect((numInputs()[3].element as HTMLInputElement).value).toBe("45");

  // Switch back to JP-02 and save both independent branches.
  selects()[1].vm.$emit("update:modelValue", "socks5://jp2");
  await flushPromises();
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Save")!
    .trigger("click");
  await flushPromises();

  expect(putOutbound).toHaveBeenCalledWith({
    outbound: "jp",
    setting: {
      probeURL: "https://www.gstatic.com/generate_204",
      probeInterval: "60s",
      type: "stickyfailover",
      stickyFailover: {
        preferredNode: "socks5://jp2",
        consecutiveFailures: 4,
        autoRecovery: {
          mode: "faster",
          consecutiveSuccesses: 6,
          minDwellMinutes: 15,
          latencyAdvantageMs: 45,
        },
        manualRecovery: {
          mode: "return",
          consecutiveSuccesses: 5,
          minDwellMinutes: 10,
          latencyAdvantageMs: 30,
        },
      },
    },
  });
});
