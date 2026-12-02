/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The management page's Account security section, as plain functions.
 *
 * What the section says about how far a change reaches, which credential a password
 * change carries, and where each of its refusals belongs. The component composes these
 * and decides nothing itself.
 *
 * Author: John Grimes
 */

import { ApiError, issuesByField } from "../api/errors.js";
import { describeCeremonyFailure } from "../passkeys/wording.js";

import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";

/**
 * What confirms a password change: the current password, or a passkey gesture made
 * in its place.
 */
export type PasswordChangeCredential =
  | { readonly kind: "password"; readonly currentPassword: string }
  | {
      readonly kind: "passkey";
      readonly assertion: AuthenticationResponseJSON;
    };

/** The body of `POST {iss}/manage/password`, which carries exactly one credential. */
export type PasswordChangeBody =
  | { readonly password: string; readonly currentPassword: string }
  | {
      readonly password: string;
      readonly assertion: AuthenticationResponseJSON;
    };

/** Where a password change's refusal is shown, keyed by the field it belongs under. */
export interface PasswordChangeFailure {
  readonly currentPassword?: string;
  readonly password?: string;
  readonly form?: string;
}

/**
 * The sentence saying how far the account's credentials reach.
 *
 * An account belongs to the tenant, not to the endpoint whose management page is
 * open, so a password changed here is changed everywhere the person signs in with
 * that tenant. Saying so up front stops it being a surprise elsewhere.
 *
 * @param tenantName - The tenant's display name.
 * @returns A sentence for the top of the section.
 * @example
 * credentialReach("Acme Health");
 * // => "Your password and passkeys belong to your Acme Health account. …"
 */
export function credentialReach(tenantName: string): string {
  return `Your password and passkeys belong to your ${tenantName} account. They work everywhere ${tenantName} has given you access, so a change made here applies to all of those places, not only this one.`;
}

/**
 * Builds the body of a password change.
 *
 * Exactly one credential is carried, because the server refuses a body with both: a
 * current password left half-typed in a form the person then abandoned for a passkey
 * must not travel with the assertion.
 *
 * @param password - The new password.
 * @param credential - What confirms the change.
 * @returns The request body.
 * @example
 * passwordChangeBody("new", { kind: "password", currentPassword: "old" });
 * // => { password: "new", currentPassword: "old" }
 */
export function passwordChangeBody(
  password: string,
  credential: PasswordChangeCredential,
): PasswordChangeBody {
  return credential.kind === "password"
    ? { password, currentPassword: credential.currentPassword }
    : { password, assertion: credential.assertion };
}

/**
 * Places a password change's refusal beside what caused it.
 *
 * A rejected current password belongs under that field, and a refused new password
 * under its own; the flags are read from the refusal body rather than matched in
 * prose. Everything else - a rejected passkey, a dismissed prompt, a lapsed session -
 * is about the form as a whole, worded as a passkey confirmation would be.
 *
 * @param error - What the change threw, or null when nothing failed.
 * @returns The messages by where they belong; empty when there is nothing to show.
 * @example
 * passwordChangeFailure(wrongPassword);
 * // => { currentPassword: "That password is not correct" }
 */
export function passwordChangeFailure(error: unknown): PasswordChangeFailure {
  if (error === null || error === undefined) {
    return {};
  }
  if (error instanceof ApiError && error.flag("passwordRejected")) {
    return { currentPassword: error.message };
  }
  const passwordIssue = issuesByField(error)["password"];
  if (passwordIssue !== undefined) {
    return { password: passwordIssue };
  }
  return { form: describeCeremonyFailure(error, "confirmation") };
}
