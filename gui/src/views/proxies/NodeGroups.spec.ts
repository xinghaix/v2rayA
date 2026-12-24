// @vitest-environment happy-dom
import { afterEach, describe, expect, test } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { mountWithApp } from "@/test/mount";
import NodeGroups from "./NodeGroups.vue";

let wrapper: VueWrapper;

afterEach(() => {
  wrapper?.unmount();
});

describe("NodeGroups membership pills and overflow folding", () => {
  test("places active group first, renders +N overflow button, and shows all groups in menu", async () => {
    wrapper = mountWithApp(NodeGroups, {
      props: {
        groups: ["proxy", "PROXY_US", "PROXY-JP", "PROXY_HK"],
        activeOutbound: "PROXY-JP",
        effectiveOutbound: "PROXY-JP",
        running: true,
        egress: true,
        maxVisible: 2,
      },
    });
    await flushPromises();

    const pills = wrapper.findAll(".node-groups__pill");
    expect(pills).toHaveLength(2);
    expect(pills[0].text()).toBe("PROXY-JP");
    expect(pills[0].classes()).toContain("node-groups__pill--active");
    expect(pills[0].find(".node-groups__dot").exists()).toBe(true);
    expect(pills[1].text()).toBe("PROXY");
    expect(pills[1].classes()).toContain("node-groups__pill--neutral");

    const more = wrapper.get(".node-groups__more");
    expect(more.text()).toBe("+2");
    await more.trigger("click");
    await flushPromises();

    const items = [
      ...document.body.querySelectorAll<HTMLElement>(".v-list-item"),
    ].map((el) => el.textContent?.trim());
    expect(items).toHaveLength(4);
    expect(items[0]).toContain("PROXY-JP");
    expect(items.join(" ")).toContain("PROXY_US");
    expect(items.join(" ")).toContain("PROXY_HK");
  });

  test("shows all groups when availableWidth is wide enough and folds progressively as width shrinks", async () => {
    wrapper = mountWithApp(NodeGroups, {
      props: {
        groups: ["proxy", "PROXY_US", "PROXY-JP", "PROXY_HK"],
        activeOutbound: "PROXY-JP",
        effectiveOutbound: "PROXY-JP",
        running: true,
        egress: true,
        availableWidth: 520,
      },
    });
    await flushPromises();
    expect(wrapper.findAll(".node-groups__pill")).toHaveLength(4);
    expect(wrapper.find(".node-groups__more").exists()).toBe(false);

    await wrapper.setProps({ availableWidth: 260 });
    await flushPromises();
    expect(wrapper.findAll(".node-groups__pill")).toHaveLength(3);
    expect(wrapper.get(".node-groups__more").text()).toBe("+1");

    await wrapper.setProps({ availableWidth: 200 });
    await flushPromises();
    expect(wrapper.findAll(".node-groups__pill")).toHaveLength(2);
    expect(wrapper.get(".node-groups__more").text()).toBe("+2");

    await wrapper.setProps({ availableWidth: 140 });
    await flushPromises();
    expect(wrapper.findAll(".node-groups__pill")).toHaveLength(1);
    expect(wrapper.get(".node-groups__pill").text()).toBe("PROXY-JP");
    expect(wrapper.get(".node-groups__more").text()).toBe("+3");
  });

  test("omits egress dot when core is stopped or node is not definite single/pinned egress", async () => {
    wrapper = mountWithApp(NodeGroups, {
      props: {
        groups: ["PROXY-JP"],
        activeOutbound: "PROXY-JP",
        effectiveOutbound: "PROXY-JP",
        running: false,
        egress: true,
        maxVisible: 2,
      },
    });
    await flushPromises();
    expect(wrapper.find(".node-groups__dot").exists()).toBe(false);
    expect(wrapper.find(".node-groups__more").exists()).toBe(false);
  });

  test("highlights fallback effective group with fallback tier when active group is empty", async () => {
    wrapper = mountWithApp(NodeGroups, {
      props: {
        groups: ["proxy", "PROXY_US"],
        activeOutbound: "EMPTY_SG",
        effectiveOutbound: "proxy",
        running: true,
        egress: true,
        maxVisible: 2,
      },
    });
    await flushPromises();

    const pills = wrapper.findAll(".node-groups__pill");
    expect(pills[0].text()).toBe("PROXY");
    expect(pills[0].classes()).toContain("node-groups__pill--fallback");
    expect(pills[0].find(".node-groups__dot--fallback").exists()).toBe(true);
  });
});
