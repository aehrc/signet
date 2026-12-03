/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";

import {
  CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES,
  credentialManagementRefusal,
  endpointOffersPasskeys,
  passwordChangeProof,
} from "./selfService.js";

import type { CredentialManagementFacts } from "./selfService.js";

/** An account every rule admits, for a test to spoil one fact of. */
const ADMITTED: CredentialManagementFacts = {
  authMode: "local",
  isPersona: false,
  hasPassword: true,
};

describe("credentialManagementRefusal", () => {
  it("admits a local account with a password at a local endpoint", () => {
    expect(credentialManagementRefusal(ADMITTED)).toBeUndefined();
  });

  it("refuses at an endpoint that federates authentication", () => {
    expect(credentialManagementRefusal({ ...ADMITTED, authMode: "oidc" })).toBe(
      "endpoint-not-local",
    );
  });

  it("refuses at an endpoint that offers personas only", () => {
    expect(
      credentialManagementRefusal({ ...ADMITTED, authMode: "persona" }),
    ).toBe("endpoint-not-local");
  });

  it("refuses an auth mode it has never heard of", () => {
    // Deny by default: a mode added later is not admitted until a rule names it.
    expect(
      credentialManagementRefusal({ ...ADMITTED, authMode: "something-new" }),
    ).toBe("endpoint-not-local");
  });

  it("refuses a persona, even one somebody gave a password", () => {
    expect(credentialManagementRefusal({ ...ADMITTED, isPersona: true })).toBe(
      "persona",
    );
  });

  it("refuses an account with no password", () => {
    expect(
      credentialManagementRefusal({ ...ADMITTED, hasPassword: false }),
    ).toBe("no-password");
  });

  it("names the endpoint first, since nothing about the account matters there", () => {
    expect(
      credentialManagementRefusal({
        authMode: "oidc",
        isPersona: true,
        hasPassword: false,
      }),
    ).toBe("endpoint-not-local");
  });

  it("has a sentence for every refusal", () => {
    for (const message of Object.values(
      CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES,
    )) {
      expect(message.length).toBeGreaterThan(20);
    }
  });
});

describe("endpointOffersPasskeys", () => {
  it("offers passkeys where local passwords are checked", () => {
    expect(endpointOffersPasskeys("local")).toBe(true);
  });

  it.each(["oidc", "persona", "something-new"])(
    "offers none at a %s endpoint",
    (mode) => {
      expect(endpointOffersPasskeys(mode)).toBe(false);
    },
  );
});

describe("passwordChangeProof", () => {
  const assertion = { id: "credential" };

  it("reads a current password", () => {
    expect(passwordChangeProof({ currentPassword: "old secret" })).toEqual({
      method: "password",
      currentPassword: "old secret",
    });
  });

  it("reads a passkey assertion", () => {
    expect(passwordChangeProof({ assertion })).toEqual({
      method: "passkey",
      assertion,
    });
  });

  it("refuses a request carrying both", () => {
    // Two proofs are not a stronger proof: deciding which one to check would be a
    // choice the server makes on the caller's behalf, and the caller may have meant
    // the other.
    expect(
      passwordChangeProof({ currentPassword: "old secret", assertion }),
    ).toBeUndefined();
  });

  it("refuses a request carrying neither", () => {
    expect(passwordChangeProof({})).toBeUndefined();
  });
});
