/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";

import { defaultScopeIssues, resolveScopeParameter } from "./defaults.js";

describe("resolveScopeParameter", () => {
  it("uses the request's scope when it sends one, ignoring the defaults", () => {
    // A client that names its scopes gets exactly those: the defaults are not
    // merged in.
    expect(resolveScopeParameter("notes:write", ["notes:read"])).toEqual({
      scope: "notes:write",
      defaulted: false,
    });
  });

  it("uses the request's scope when the client has no defaults", () => {
    expect(resolveScopeParameter("openid profile", [])).toEqual({
      scope: "openid profile",
      defaulted: false,
    });
  });

  it("falls back to the defaults when the scope parameter is absent", () => {
    expect(resolveScopeParameter(undefined, ["openid", "notes:read"])).toEqual({
      scope: "openid notes:read",
      defaulted: true,
    });
  });

  it("treats an empty or whitespace-only scope as absent", () => {
    // RFC 6749 gives an empty scope no meaning of its own, so it is the same
    // request as one that omits the parameter.
    for (const raw of ["", "   ", "\t\n"]) {
      expect(resolveScopeParameter(raw, ["notes:read"])).toEqual({
        scope: "notes:read",
        defaulted: true,
      });
    }
  });

  it("resolves to nothing when the scope is absent and there are no defaults", () => {
    // The caller refuses this with invalid_scope, as it always has.
    expect(resolveScopeParameter(undefined, [])).toBeUndefined();
    expect(resolveScopeParameter("  ", [])).toBeUndefined();
  });
});

describe("defaultScopeIssues", () => {
  it("accepts defaults that are all in the allowlist on an OAuth endpoint", () => {
    expect(
      defaultScopeIssues("oauth", ["openid", "notes:read"], ["notes:read"]),
    ).toEqual([]);
  });

  it("accepts no defaults on either kind", () => {
    expect(defaultScopeIssues("oauth", ["openid"], [])).toEqual([]);
    expect(defaultScopeIssues("smart", ["openid"], [])).toEqual([]);
  });

  it("refuses any default on a SMART endpoint", () => {
    // SMART App Launch requires an app to send its scopes, so a SMART client may
    // not have a fallback.
    const issues = defaultScopeIssues("smart", ["openid"], ["openid"]);
    expect(issues).toHaveLength(1);
    expect(issues[0]?.path).toBe("defaultScopes");
    expect(issues[0]?.message).toContain("SMART on FHIR");
  });

  it("refuses a default outside the allowlist, naming each one", () => {
    const issues = defaultScopeIssues(
      "oauth",
      ["openid", "notes:read"],
      ["notes:read", "notes:write", "admin"],
    );
    expect(issues).toHaveLength(1);
    expect(issues[0]?.path).toBe("defaultScopes");
    expect(issues[0]?.message).toContain("notes:write");
    expect(issues[0]?.message).toContain("admin");
    expect(issues[0]?.message).not.toContain("notes:read");
  });

  it("compares scopes as exact strings", () => {
    // OAuth scopes are opaque: a prefix or a different case is another scope.
    expect(
      defaultScopeIssues("oauth", ["notes:read"], ["notes:read:all"]),
    ).toHaveLength(1);
    expect(
      defaultScopeIssues("oauth", ["notes:read"], ["Notes:Read"]),
    ).toHaveLength(1);
  });
});
