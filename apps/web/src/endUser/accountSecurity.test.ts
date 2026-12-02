/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";

import {
  credentialReach,
  passwordChangeBody,
  passwordChangeFailure,
} from "./accountSecurity.js";
import { ApiError } from "../api/errors.js";

import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";

/** An assertion as the browser returns it; its contents do not matter here. */
const assertion: AuthenticationResponseJSON = {
  id: "credential",
  rawId: "credential",
  type: "public-key",
  clientExtensionResults: {},
  response: {
    authenticatorData: "data",
    clientDataJSON: "client",
    signature: "signature",
  },
};

/** A browser ceremony failure, which arrives as a `DOMException`-shaped error. */
function ceremonyError(name: string): Error {
  const error = new Error("the browser said no");
  error.name = name;
  return error;
}

describe("credentialReach", () => {
  it("names the tenant, since the account is the tenant's and not this endpoint's", () => {
    expect(credentialReach("Acme Health")).toBe(
      "Your password and passkeys belong to your Acme Health account. They work everywhere Acme Health has given you access, so a change made here applies to all of those places, not only this one.",
    );
  });
});

describe("passwordChangeBody", () => {
  it("carries the current password when that is what confirms the change", () => {
    expect(
      passwordChangeBody("new password", {
        kind: "password",
        currentPassword: "old password",
      }),
    ).toEqual({ password: "new password", currentPassword: "old password" });
  });

  it("carries the assertion, and no current password, when a passkey confirms it", () => {
    // The server refuses a body with both, so the passkey path must not leave a
    // half-typed current password in the request.
    const body = passwordChangeBody("new password", {
      kind: "passkey",
      assertion,
    });
    expect(body).toEqual({ password: "new password", assertion });
    expect("currentPassword" in body).toBe(false);
  });
});

describe("passwordChangeFailure", () => {
  it("puts a rejected current password beneath that field", () => {
    const error = new ApiError(
      401,
      "invalid_request",
      "That password is not correct",
      [],
      { passwordRejected: true },
    );
    expect(passwordChangeFailure(error)).toEqual({
      currentPassword: "That password is not correct",
    });
  });

  it("reports a rejected passkey for the form as a whole", () => {
    const error = new ApiError(
      401,
      "invalid_request",
      "That passkey was not accepted",
      [],
      { passkeyRejected: true },
    );
    expect(passwordChangeFailure(error)).toEqual({
      form: "That passkey was not accepted",
    });
  });

  it("puts a refused new password beneath the new password", () => {
    // The server's own bound, met only when the client's check was bypassed or
    // disagrees; it still belongs beside the field that caused it.
    const error = new ApiError(400, "invalid_request", "Too short", [
      { path: "password", message: "Use at least 8 characters" },
    ]);
    expect(passwordChangeFailure(error)).toEqual({
      password: "Use at least 8 characters",
    });
  });

  it("describes a dismissed passkey prompt rather than naming the exception", () => {
    expect(passwordChangeFailure(ceremonyError("NotAllowedError"))).toEqual({
      form: "The passkey check was not completed.",
    });
  });

  it("passes any other refusal through for the form", () => {
    expect(
      passwordChangeFailure(
        new ApiError(401, "unauthenticated", "Sign in again"),
      ),
    ).toEqual({ form: "Sign in again" });
  });

  it("says nothing when nothing failed", () => {
    expect(passwordChangeFailure(null)).toEqual({});
  });
});
