import { describe, expect, it } from "vitest";
import { eventSummary, fmt } from "./api";

describe("formatting", () => {
  it("summarises events with the fields analysts scan for", () => {
    expect(eventSummary({ id: "1", ts: "", category: "process", source: "sysmon", action: "process_start", host: "ws-1",
      fields: { CommandLine: "vssadmin delete shadows" } })).toBe("process/process_start  host=ws-1  vssadmin delete shadows");
  });
  it("formats latency", () => {
    expect(fmt.ms(23)).toBe("23 ms");
    expect(fmt.ms(1500)).toBe("1.50 s");
  });
});

describe("event summary", () => {
  it("includes destination port with address", () => {
    expect(eventSummary({ id: "2", ts: "", category: "network", source: "zeek", action: "connect", dst_ip: "198.51.100.1", dst_port: 443 }))
      .toBe("network/connect  dst=198.51.100.1:443");
  });
  it("formats integers with grouping", () => {
    expect(fmt.int(1001110)).toBe("1,001,110");
  });
});
