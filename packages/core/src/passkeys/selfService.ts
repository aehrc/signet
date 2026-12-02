/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * What an end user may do to their own credentials, as arithmetic over plain data.
 *
 * The management page lets a person add and remove passkeys and change their password
 * without an administrator. Two decisions sit in front of every one of those
 * operations, and both are made here so that the page deciding what to offer and the
 * server deciding what to accept cannot disagree:
 *
 *   - Whether the account may manage credentials at all, at the endpoint it is signed
 *     in at. Only an endpoint that checks local passwords has passwords to manage, and
 *     only an account that has one may hold passkeys: a passkey is an additional way
 *     in, never the only one, and a persona has no credential by design.
 *   - Which proof a password change carries. A current password, or a fresh passkey
 *     gesture standing in for it - exactly one, never both and never neither.
 *
 * Author: John Grimes
 */

/** Why an account may not manage its own credentials. */
export type CredentialManagementRefusal =
  /** The endpoint does not check local passwords, so there is nothing to manage. */
  | "endpoint-not-local"
  /** A persona is selected from a picker, and holds no credential by design. */
  | "persona"
  /** Passkeys are additional to a password, so an account without one holds none. */
  | "no-password";

/** Everything the decision is made from. */
export interface CredentialManagementFacts {
  /** The `auth_mode` of the endpoint the person is signed in at. */
  readonly authMode: string;
  /** Whether the account is a persona. */
  readonly isPersona: boolean;
  /** Whether the account has a password set. */
  readonly hasPassword: boolean;
}

/** What the person is told for each refusal. */
export const CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES: Readonly<
  Record<CredentialManagementRefusal, string>
> = {
  "endpoint-not-local":
    "This endpoint does not sign people in with a password, so it has no passwords or passkeys to manage",
  persona:
    "A persona has no password or passkeys: it is selected from a picker, not signed into",
  "no-password":
    "This account has no password yet. Ask your administrator for an invitation link to set one.",
};

/**
 * Whether an endpoint offers passkeys to its end users at all.
 *
 * Only an endpoint that checks local passwords does: a passkey is an additional way
 * into an account that has a password, and an endpoint that federates sign-in or
 * offers personas has no such accounts to sign in. Any mode other than `local` is
 * refused, including one added later - a mode is admitted by naming it here, never by
 * its absence from a list of exclusions.
 *
 * @param authMode - The endpoint's `auth_mode`.
 * @returns True when the endpoint's sign-in and management pages offer passkeys.
 * @example
 * ```ts
 * endpointOffersPasskeys("local"); // true
 * endpointOffersPasskeys("oidc"); // false
 * ```
 */
export function endpointOffersPasskeys(authMode: string): boolean {
  return authMode === "local";
}

/**
 * Decides whether an account may manage its password and passkeys at an endpoint.
 *
 * Admits only an account with a password, that is not a persona, signed in at an
 * endpoint that offers passkeys - see {@link endpointOffersPasskeys}.
 *
 * @param facts - The endpoint's mode and the account's state.
 * @returns Undefined when the account may manage its credentials, otherwise the first
 *   rule that refused.
 * @example
 * ```ts
 * credentialManagementRefusal({
 *   authMode: "local",
 *   isPersona: false,
 *   hasPassword: true,
 * }); // undefined
 * ```
 */
export function credentialManagementRefusal(
  facts: CredentialManagementFacts,
): CredentialManagementRefusal | undefined {
  if (!endpointOffersPasskeys(facts.authMode)) {
    return "endpoint-not-local";
  }
  if (facts.isPersona) {
    return "persona";
  }
  if (!facts.hasPassword) {
    return "no-password";
  }
  return undefined;
}

/** What a password change may carry as proof that the caller holds the account. */
export interface PasswordChangeEvidence<A> {
  readonly currentPassword?: string | undefined;
  readonly assertion?: A | undefined;
}

/** The one proof a password change carries. */
export type PasswordChangeProof<A> =
  | { readonly method: "password"; readonly currentPassword: string }
  | { readonly method: "passkey"; readonly assertion: A };

/**
 * Reads which proof a password change carries.
 *
 * Exactly one of the two is accepted. A request carrying both is refused rather than
 * having one of them chosen for it: which proof was checked is what the audit trail
 * records, and a caller who sent both may have meant either.
 *
 * @param evidence - The request's current password and passkey assertion, either of
 *   which may be absent.
 * @returns The proof, or undefined when the request carries neither or both.
 * @example
 * ```ts
 * passwordChangeProof({ currentPassword: "old" });
 * // { method: "password", currentPassword: "old" }
 * ```
 */
export function passwordChangeProof<A>(
  evidence: PasswordChangeEvidence<A>,
): PasswordChangeProof<A> | undefined {
  const { currentPassword, assertion } = evidence;
  if (currentPassword !== undefined && assertion === undefined) {
    return { method: "password", currentPassword };
  }
  if (assertion !== undefined && currentPassword === undefined) {
    return { method: "passkey", assertion };
  }
  return undefined;
}
