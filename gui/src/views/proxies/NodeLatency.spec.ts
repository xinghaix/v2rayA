// @vitest-environment happy-dom
import { describe, expect, test } from "vitest";
import { mountWithApp } from "@/test/mount";
import NodeLatency from "./NodeLatency.vue";

describe("NodeLatency", () => {
  test("colors numeric ms thresholds and hides title on placeholders", () => {
    const fast = mountWithApp(NodeLatency, { props: { latency: "85ms" } });
    expect(fast.get(".node-latency").classes()).toContain("text-primary");
    expect(fast.get(".node-latency").attributes("title")).toBe("85ms");
    fast.unmount();

    const medium = mountWithApp(NodeLatency, { props: { latency: "320 ms" } });
    expect(medium.get(".node-latency").classes()).toContain("text-tertiary");
    medium.unmount();

    const slow = mountWithApp(NodeLatency, { props: { latency: "650ms" } });
    expect(slow.get(".node-latency").classes()).toContain("text-error");
    slow.unmount();

    const empty = mountWithApp(NodeLatency, { props: { latency: "" } });
    expect(empty.get(".node-latency").text()).toBe("—");
    expect(empty.get(".node-latency").classes()).toContain(
      "text-on-surface-variant",
    );
    expect(empty.get(".node-latency").attributes("title")).toBeUndefined();
    empty.unmount();
  });

  test("colors error strings as error and preserves full text in title", () => {
    const dnsErr =
      "lookup b76c5sh0-fde6.aws-agent.biz on 127.2.0.17:53: no such host";
    const w = mountWithApp(NodeLatency, { props: { latency: dnsErr } });
    expect(w.get(".node-latency").text()).toBe(dnsErr);
    expect(w.get(".node-latency").classes()).toContain("text-error");
    expect(w.get(".node-latency").attributes("title")).toBe(dnsErr);
    w.unmount();

    const timeout = mountWithApp(NodeLatency, {
      props: { latency: "TIMEOUT" },
    });
    expect(timeout.get(".node-latency").classes()).toContain("text-error");
    timeout.unmount();
  });

  test("renders progress indicator while testing without error styling", () => {
    const w = mountWithApp(NodeLatency, { props: { latency: "testing…" } });
    expect(w.find(".v-progress-circular").exists()).toBe(true);
    expect(w.get(".node-latency").classes()).toContain(
      "text-on-surface-variant",
    );
    expect(w.get(".node-latency").attributes("title")).toBeUndefined();
    w.unmount();
  });
});
