/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";

import { END_USER_PASSWORD_MIN_LENGTH } from "./admin/users.js";
import {
  passwordChangeSchema,
  passwordRecoverySchema,
} from "./endUserCredentials.js";

const PASSWORD = "a new password";
const ASSERTION = { id: "credential", response: {} };

describe("passwordChangeSchema", () => {
  it("accepts a new password with the current one", () => {
    expect(
      passwordChangeSchema.safeParse({
        password: PASSWORD,
        currentPassword: "the old one",
      }).success,
    ).toBe(true);
  });

  it("accepts a new password with a passkey assertion", () => {
    expect(
      passwordChangeSchema.safeParse({
        password: PASSWORD,
        assertion: ASSERTION,
      }).success,
    ).toBe(true);
  });

  it("refuses both proofs together", () => {
    expect(
      passwordChangeSchema.safeParse({
        password: PASSWORD,
        currentPassword: "the old one",
        assertion: ASSERTION,
      }).success,
    ).toBe(false);
  });

  it("refuses a change carrying no proof", () => {
    expect(passwordChangeSchema.safeParse({ password: PASSWORD }).success).toBe(
      false,
    );
  });

  it("refuses a new password shorter than the minimum", () => {
    expect(
      passwordChangeSchema.safeParse({
        password: "x".repeat(END_USER_PASSWORD_MIN_LENGTH - 1),
        currentPassword: "the old one",
      }).success,
    ).toBe(false);
  });
});

describe("passwordRecoverySchema", () => {
  it("accepts a new password with an assertion", () => {
    expect(
      passwordRecoverySchema.safeParse({
        password: PASSWORD,
        assertion: ASSERTION,
      }).success,
    ).toBe(true);
  });

  it("refuses recovery without an assertion", () => {
    expect(
      passwordRecoverySchema.safeParse({ password: PASSWORD }).success,
    ).toBe(false);
  });

  it("refuses a new password shorter than the minimum", () => {
    expect(
      passwordRecoverySchema.safeParse({
        password: "x".repeat(END_USER_PASSWORD_MIN_LENGTH - 1),
        assertion: ASSERTION,
      }).success,
    ).toBe(false);
  });
});
