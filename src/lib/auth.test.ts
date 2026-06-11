import { describe, expect, it } from "vitest";
import { normalizePasscode } from "./auth";

describe("normalizePasscode", () => {
  it("trims accidental whitespace", () => {
    expect(normalizePasscode("  secret-code  ")).toBe("secret-code");
  });

  it("removes matching outer quotes", () => {
    expect(normalizePasscode('"secret-code"')).toBe("secret-code");
    expect(normalizePasscode("'secret-code'")).toBe("secret-code");
  });

  it("accepts an accidentally pasted environment variable line", () => {
    expect(normalizePasscode("ORDER_ENTRY_PASSCODE=secret-code")).toBe("secret-code");
  });
});
