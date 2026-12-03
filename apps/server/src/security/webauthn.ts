/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The WebAuthn ceremonies, once, for every account that holds passkeys.
 *
 * Console identities and end users register and present passkeys in exactly the same
 * way; what differs is where the rows live and which audit events a ceremony writes.
 * Everything that is the same lives here: the relying party, the options handed to
 * the browser, and the verification of what it sends back. Two copies of the
 * verification would be two chances to get the origin check or the counter rule wrong
 * on one surface and not the other.
 *
 * **The relying party is the deployment's public URL**, never a request header. A
 * Host-derived RP ID would let a misrouted request bind credentials to an identity
 * the operator did not choose, and the origin check in `clientDataJSON` is the whole
 * of the phishing resistance a passkey buys - it is worth exactly what the value it
 * is compared against is worth. Every tenant and the console share it, so a credential
 * is resolved to its account by its identifier, and each surface refuses one that is
 * not an account it serves.
 *
 * **User verification is decided by the policy, not the library**, at sign-in. The
 * assertion is verified with `requireUserVerification` off and `decidePasskeySignIn`
 * in `@signet/core` then refuses an assertion whose authenticator did not verify its
 * user, so the rule that lets a passkey stand in for a second factor is stated once,
 * where both its directions are tested.
 *
 * Author: John Grimes
 */

import {
  decidePasskeySignIn,
  PASSKEY_CHALLENGE_TTL_SECONDS,
} from "@signet/core";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";

import type { PasskeySignInRefusal } from "@signet/core";
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";

/** How the browser is told to identify this deployment. */
export interface RelyingParty {
  /** The RP ID: the hostname credentials are scoped to. */
  readonly id: string;
  /** The origin a ceremony must have been performed on. */
  readonly origin: string;
  /** What the browser shows the person during the prompt. */
  readonly name: string;
}

/**
 * The relying party, derived from the deployment's public URL and nothing else.
 *
 * `publicUrl` is already the source of truth for whether a session cookie is marked
 * `Secure`, so a passkey bound to a different identity than the cookie is not a state
 * this deployment can reach.
 *
 * @param publicUrl - `SIGNET_PUBLIC_URL`.
 * @returns The RP ID, the origin and the display name.
 * @example
 * ```ts
 * relyingParty("https://signet.example.org/");
 * // { id: "signet.example.org", origin: "https://signet.example.org", name: "Signet" }
 * ```
 */
export function relyingParty(publicUrl: string): RelyingParty {
  const url = new URL(publicUrl);
  return { id: url.hostname, origin: url.origin, name: "Signet" };
}

/**
 * When a challenge minted at `now` stops being valid.
 *
 * @param now - The server's clock.
 * @returns The expiry to store with the challenge.
 */
export function passkeyChallengeExpiry(now: Date): Date {
  return new Date(now.getTime() + PASSKEY_CHALLENGE_TTL_SECONDS * 1000);
}

/** A stored passkey, as much of it as a ceremony reads. */
export interface StoredPasskey {
  readonly id: string;
  /** The credential's base64url identifier. */
  readonly credentialId: string;
  /** The COSE public key, base64url. */
  readonly publicKey: string;
  readonly counter: number;
  readonly transports: readonly string[];
}

/** The account a registration is for, as the browser's prompt names it. */
export interface PasskeyAccount {
  /** The account identifier, so a re-registration replaces rather than accumulates. */
  readonly id: string;
  /** What the browser's picker lists the credential under. */
  readonly name: string;
  readonly displayName: string;
}

/** Credential descriptors for the passkeys an account already holds. */
function descriptors(passkeys: readonly StoredPasskey[]) {
  return passkeys.map((passkey) => ({
    id: passkey.credentialId,
    transports: passkey.transports as AuthenticatorTransportFuture[],
  }));
}

/**
 * The options that begin a registration.
 *
 * A discoverable credential with user verification required, so the passkey can be
 * used without typing a username and stands in for a second factor. The account's
 * existing passkeys are excluded, which is what stops the same authenticator being
 * registered twice: the browser refuses rather than the server having to detect a
 * duplicate afterwards.
 *
 * @param publicUrl - `SIGNET_PUBLIC_URL`.
 * @param account - Who the credential is for.
 * @param existing - The passkeys the account already holds.
 * @returns The options to hand to `navigator.credentials.create`.
 */
export async function passkeyRegistrationOptions(
  publicUrl: string,
  account: PasskeyAccount,
  existing: readonly StoredPasskey[],
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const party = relyingParty(publicUrl);
  return await generateRegistrationOptions({
    rpName: party.name,
    rpID: party.id,
    userName: account.name,
    userDisplayName: account.displayName,
    userID: new TextEncoder().encode(account.id),
    attestationType: "none",
    excludeCredentials: descriptors(existing),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
  });
}

/** What a verified registration produced, ready to store. */
export interface RegisteredPasskey {
  readonly credentialId: string;
  /** The COSE public key, base64url. */
  readonly publicKey: string;
  readonly counter: number;
  readonly transports: string[];
}

/**
 * Verifies a registration response.
 *
 * The challenge is spent inside the library's own verification, through the callback
 * it offers for exactly this: the value being checked is the one from the signed
 * `clientDataJSON`, so there is no second parse of the ceremony to disagree with the
 * first. `spendChallenge` consumes the stored challenge and answers whether it was
 * minted for this account; a challenge that turns out to belong to somebody else is
 * spent all the same and then refused, since single use is a property of presenting
 * it, not of presenting it successfully.
 *
 * @param publicUrl - `SIGNET_PUBLIC_URL`.
 * @param response - The browser's `RegistrationResponseJSON`, unvalidated.
 * @param spendChallenge - Consumes the challenge and says whether it is acceptable.
 * @returns The credential to store, or undefined when the ceremony did not verify.
 */
export async function verifyPasskeyRegistration(
  publicUrl: string,
  response: unknown,
  spendChallenge: (challenge: string) => Promise<boolean>,
): Promise<RegisteredPasskey | undefined> {
  const party = relyingParty(publicUrl);
  const verification = await verifyRegistrationResponse({
    response: response as RegistrationResponseJSON,
    expectedChallenge: spendChallenge,
    expectedOrigin: party.origin,
    expectedRPID: party.id,
    requireUserVerification: true,
  }).catch(() => {});

  if (verification === undefined || !verification.verified) {
    return undefined;
  }
  const { credential } = verification.registrationInfo;
  return {
    credentialId: credential.id,
    publicKey: isoBase64URL.fromBuffer(credential.publicKey),
    counter: credential.counter,
    transports: [...(credential.transports ?? [])],
  };
}

/**
 * The options that begin an authentication.
 *
 * With no passkeys named, `allowCredentials` is empty and the browser asks the person
 * which passkey to use - so no identifier is typed and the server is never asked
 * "does this account have a passkey?", a question whose honest answer enumerates
 * accounts. Naming them is for a person who is already signed in and is proving it
 * again, where there is nothing left to enumerate.
 *
 * @param publicUrl - `SIGNET_PUBLIC_URL`.
 * @param allowed - The passkeys the ceremony may use, or none for any.
 * @returns The options to hand to `navigator.credentials.get`.
 */
export async function passkeyAuthenticationOptions(
  publicUrl: string,
  allowed: readonly StoredPasskey[] = [],
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return await generateAuthenticationOptions({
    rpID: relyingParty(publicUrl).id,
    allowCredentials: descriptors(allowed),
    userVerification: "required",
  });
}

/** Why an assertion was refused. For the audit trail, never for the caller. */
export type PasskeyAssertionRefusal =
  | PasskeySignInRefusal
  /** The signature, origin, RP ID or challenge did not verify. */
  | "ceremony-rejected";

/** A passkey and the account holding it, however the surface represents accounts. */
export interface PasskeyHolder<U> {
  readonly passkey: StoredPasskey;
  readonly user: U;
}

/** The outcome of an assertion: the holder, or why it was refused. */
export type PasskeyAssertion<U> =
  | ({ readonly ok: true } & PasskeyHolder<U>)
  | {
      readonly ok: false;
      readonly reason: PasskeyAssertionRefusal;
      /** The account the credential named, when it named one. */
      readonly user?: U;
    };

/** How a surface reaches its own rows during an assertion. */
export interface PasskeyAssertionSurface<U> {
  /** `SIGNET_PUBLIC_URL`. */
  readonly publicUrl: string;
  /** Resolves a credential identifier to a passkey and an account this surface serves. */
  readonly find: (
    credentialId: string,
  ) => Promise<PasskeyHolder<U> | undefined>;
  /** Whether the account is locked out. */
  readonly accountDisabled: (user: U) => boolean;
  /** Consumes the challenge and says whether it is acceptable for this ceremony. */
  readonly spendChallenge: (challenge: string) => Promise<boolean>;
  /** Records the use, under the counter condition; false when the counter stalled. */
  readonly recordUse: (passkeyId: string, counter: number) => Promise<boolean>;
}

/**
 * Verifies an assertion and applies the sign-in policy.
 *
 * The order is: find the credential, spend the challenge and check the signature,
 * then apply `decidePasskeySignIn`, then record the use. An unknown credential is
 * refused before the challenge is touched - there is nothing to verify against, and a
 * caller who has not shown they hold anything does not get to spend one. A counter
 * that the conditional update then refuses is a concurrent sign-in having advanced it
 * underneath this one, and is refused as a regression: one of the two may be a clone.
 *
 * @param surface - Where the surface's rows are, and the assertion's context.
 * @param assertion - The browser's `AuthenticationResponseJSON`, unvalidated.
 * @returns The holder, or the first rule that refused.
 */
export async function verifyPasskeyAssertion<U>(
  surface: PasskeyAssertionSurface<U>,
  assertion: unknown,
): Promise<PasskeyAssertion<U>> {
  const response = assertion as Partial<AuthenticationResponseJSON> | null;
  const credentialId = response?.id;
  const holder =
    typeof credentialId === "string"
      ? await surface.find(credentialId)
      : undefined;
  if (holder === undefined) {
    return { ok: false, reason: "unknown-credential" };
  }

  const party = relyingParty(surface.publicUrl);
  const { passkey, user } = holder;
  const verification = await verifyAuthenticationResponse({
    response: assertion as AuthenticationResponseJSON,
    expectedChallenge: surface.spendChallenge,
    expectedOrigin: party.origin,
    expectedRPID: party.id,
    credential: {
      id: passkey.credentialId,
      publicKey: isoBase64URL.toBuffer(passkey.publicKey),
      counter: passkey.counter,
      transports: passkey.transports as AuthenticatorTransportFuture[],
    },
    // Decided by the policy below instead, so the rule has one home.
    requireUserVerification: false,
  }).catch(() => {});
  if (verification === undefined || !verification.verified) {
    return { ok: false, reason: "ceremony-rejected", user };
  }

  const { newCounter, userVerified } = verification.authenticationInfo;
  const decision = decidePasskeySignIn({
    credential: { counter: passkey.counter },
    accountDisabled: surface.accountDisabled(user),
    userVerified,
    reportedCounter: newCounter,
  });
  if (!decision.ok) {
    return { ok: false, reason: decision.reason, user };
  }

  if (!(await surface.recordUse(passkey.id, newCounter))) {
    return { ok: false, reason: "counter-regressed", user };
  }
  return { ok: true, passkey, user };
}
