import { describe, expect, it } from "vitest";
import { resolveConfig, type FileConfig } from "../src/config/config";

const file: FileConfig = {
  mode: "auto",
  standalone: { red: "http://127.0.0.1:8912/", blue: "http://127.0.0.1:8010", grc: "http://127.0.0.1:8001" },
  integrated: { red: "http://127.0.0.1:8002", blue: "http://127.0.0.1:8003", grc: "http://127.0.0.1:8001" },
  pollSeconds: 15,
};

describe("resolveConfig", () => {
  it("auto: standalone when GRC is down, integrated when it answers", () => {
    expect(resolveConfig(file, {}, false).mode).toBe("standalone");
    const i = resolveConfig(file, {}, true);
    expect(i.mode).toBe("integrated");
    expect(i.urls.red).toBe("http://127.0.0.1:8002");
  });
  it("trims trailing slashes and applies browser overrides", () => {
    const c = resolveConfig(file, { mode: "standalone", blue: "http://localhost:9999/" }, true);
    expect(c.mode).toBe("standalone");
    expect(c.modeSource).toBe("override");
    expect(c.urls).toEqual({ red: "http://127.0.0.1:8912", blue: "http://localhost:9999", grc: "http://127.0.0.1:8001" });
    expect(c.pollMs).toBe(15000);
  });
});
