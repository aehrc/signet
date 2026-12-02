/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The end-user surfaces' own API layer.
 *
 * Separate from the console's because the paths and the credential are different:
 * everything here lives under an endpoint's issuer, and the session cookie - where there
 * is one - is scoped to that issuer's path. Sharing the console's client would mean one
 * module whose base path depended on which surface called it.
 *
 * The interaction API is the interesting part. It has no credential at all: the session
 * identifier in the URL grants nothing, and every handler re-derives the current step
 * from the stored row rather than trusting the page that posted to it. So a page cannot
 * skip a step by calling the next one - it is answered with the step it is actually on,
 * which is exactly what these functions return.
 *
 * Author: John Grimes
 */

import { requestJson } from "../api/request.js";

import type { PasswordChangeBody } from "./accountSecurity.js";
import type {
  PasskeyRegistration,
  PasskeyRemoval,
  PasskeyView,
} from "../api/types.js";
import type { InteractionView as InteractionState } from "@signet/contracts";
import type { TenantBranding } from "@signet/core";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

export type {
  InteractionStep,
  InteractionView as InteractionState,
} from "@signet/contracts";

/** The path prefix of the tenant the current page belongs to. */
function tenantBase(tenant: string): string {
  return `/t/${encodeURIComponent(tenant)}`;
}

/** The path prefix of the endpoint the current page belongs to. */
export function issuerBase(tenant: string, endpoint: string): string {
  return `${tenantBase(tenant)}/e/${encodeURIComponent(endpoint)}`;
}

/**
 * Makes a request under the endpoint's issuer.
 *
 * The fetch itself is shared with the console; what differs is the refusal body, so the
 * normalisation is supplied here.
 */
async function request<T>(
  path: string,
  options: {
    readonly method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
    readonly body?: unknown;
    readonly headers?: Readonly<Record<string, string>>;
  } = {},
): Promise<T> {
  return await requestJson<T>(path, {
    ...options,
    normaliseError: normaliseOAuthError,
  });
}

/**
 * Reshapes an OAuth-style error body into the one `toApiError` reads.
 *
 * The OAuth endpoints answer with `error` and `error_description`, which is what RFC 6749
 * requires and what a client library expects. The shared error type reads `message`, so
 * the two are reconciled here rather than in the error type - the wire format is not
 * negotiable and the internal one is.
 */
function normaliseOAuthError(body: unknown): unknown {
  if (typeof body !== "object" || body === null) {
    return body;
  }
  const record = body as Record<string, unknown>;
  if (typeof record["message"] === "string") {
    return record;
  }
  return {
    ...record,
    message:
      typeof record["error_description"] === "string"
        ? record["error_description"]
        : "That request was refused",
  };
}

/**
 * Reads a tenant's branding: null when it has no logo and the pages keep the Signet
 * wordmark. Under `/t/{tenant}` rather than an issuer, because the console reads it
 * too.
 */
export async function readBranding(
  tenant: string,
): Promise<TenantBranding | null> {
  const { branding } = await request<{
    readonly branding: TenantBranding | null;
  }>(`${tenantBase(tenant)}/branding`);
  return branding;
}

/** Reads the current step of an authorization. */
export async function readInteraction(
  tenant: string,
  endpoint: string,
  session: string,
): Promise<InteractionState> {
  return await request<InteractionState>(
    `${issuerBase(tenant, endpoint)}/interaction/${encodeURIComponent(session)}`,
  );
}

/** How the end user is signing in. */
export type LoginCredentials =
  | { readonly username: string; readonly password: string }
  | { readonly personaId: string };

/** Signs in, and returns whatever step the authorization is now on. */
export async function submitLogin(
  tenant: string,
  endpoint: string,
  session: string,
  credentials: LoginCredentials,
): Promise<InteractionState> {
  return await request<InteractionState>(
    `${issuerBase(tenant, endpoint)}/interaction/${encodeURIComponent(session)}/login`,
    { method: "POST", body: credentials },
  );
}

/** Records the chosen patient, and optionally encounter. */
export async function submitContext(
  tenant: string,
  endpoint: string,
  session: string,
  chosen: { readonly patient?: string; readonly encounter?: string },
): Promise<InteractionState> {
  return await request<InteractionState>(
    `${issuerBase(tenant, endpoint)}/interaction/${encodeURIComponent(session)}/context`,
    { method: "POST", body: chosen },
  );
}

/** Approves or declines the request. */
export async function submitConsent(
  tenant: string,
  endpoint: string,
  session: string,
  approve: boolean,
): Promise<InteractionState> {
  return await request<InteractionState>(
    `${issuerBase(tenant, endpoint)}/interaction/${encodeURIComponent(session)}/consent`,
    { method: "POST", body: { approve } },
  );
}

/** What the management page shows. */
export interface ManagementView {
  /** What the endpoint secures, which decides how a scope is phrased. */
  readonly endpointKind: "smart" | "oauth";
  readonly user: {
    readonly displayName: string;
    readonly username: string;
    readonly fhirUser: string | null;
  };
  readonly authorizations: readonly {
    /** The consent behind a standing grant, or null for access backed only by tokens. */
    readonly consentId: string | null;
    readonly clientId: string;
    readonly clientName: string;
    readonly logoUrl: string | null;
    readonly scope: readonly string[];
    readonly grantedAt: string;
    readonly expiresAt: string | null;
    readonly revokedAt: string | null;
    readonly active: boolean;
    /** Whether a stored consent backs this entry, making it a standing grant. */
    readonly standing: boolean;
  }[];
  readonly liveTokens: {
    readonly access: number;
    readonly refresh: number;
  };
}

/** Signs an end user in to the management page. */
export async function manageSignIn(
  tenant: string,
  endpoint: string,
  credentials: LoginCredentials,
): Promise<{ user: ManagementView["user"] }> {
  return await request<{ user: ManagementView["user"] }>(
    `${issuerBase(tenant, endpoint)}/manage/session`,
    { method: "POST", body: credentials },
  );
}

/** Signs an end user out of the management page. */
export async function manageSignOut(
  tenant: string,
  endpoint: string,
): Promise<void> {
  await request<void>(`${issuerBase(tenant, endpoint)}/manage/session`, {
    method: "DELETE",
  });
}

/** Reads what this person has granted. */
export async function readAuthorizations(
  tenant: string,
  endpoint: string,
): Promise<ManagementView> {
  return await request<ManagementView>(
    `${issuerBase(tenant, endpoint)}/manage/authorizations`,
  );
}

/** Withdraws one app's access: its consent and its live tokens. */
export async function revokeAuthorization(
  tenant: string,
  endpoint: string,
  clientId: string,
): Promise<{
  readonly consentsRevoked: number;
  readonly accessTokensRevoked: number;
  readonly refreshTokensRevoked: number;
}> {
  return await request(`${issuerBase(tenant, endpoint)}/manage/revoke`, {
    method: "POST",
    body: { clientId },
  });
}

/**
 * Makes a request under the endpoint's management path, `{iss}/manage`.
 *
 * @param tenant - The tenant's slug.
 * @param endpoint - The endpoint's slug.
 * @param path - The path below `/manage`, starting with a slash.
 * @param options - The method and body, as {@link request} takes them.
 * @param options.method - The HTTP method; GET when omitted.
 * @param options.body - The JSON body, if there is one.
 */
async function manageRequest<T>(
  tenant: string,
  endpoint: string,
  path: string,
  options: {
    readonly method?: "GET" | "POST" | "DELETE";
    readonly body?: unknown;
  } = {},
): Promise<T> {
  return await request<T>(
    `${issuerBase(tenant, endpoint)}/manage${path}`,
    options,
  );
}

/**
 * Begins an unauthenticated passkey sign-in at the endpoint.
 *
 * The options name no credential: the browser offers whichever passkeys it holds for
 * this site, and the server decides afterwards whether the one chosen belongs to an
 * account with access here. The same options serve the authorization page, the
 * management page's sign-in and password recovery.
 */
export async function requestPasskeySignInOptions(
  tenant: string,
  endpoint: string,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return await request<PublicKeyCredentialRequestOptionsJSON>(
    `${issuerBase(tenant, endpoint)}/passkey/options`,
    { method: "POST" },
  );
}

/** Signs in to an authorization with a passkey, and returns the step it is now on. */
export async function submitPasskeyLogin(
  tenant: string,
  endpoint: string,
  session: string,
  assertion: AuthenticationResponseJSON,
): Promise<InteractionState> {
  return await request<InteractionState>(
    `${issuerBase(tenant, endpoint)}/interaction/${encodeURIComponent(session)}/passkey`,
    { method: "POST", body: assertion },
  );
}

/** Signs an end user in to the management page with a passkey. */
export async function manageSignInWithPasskey(
  tenant: string,
  endpoint: string,
  assertion: AuthenticationResponseJSON,
): Promise<{ user: ManagementView["user"] }> {
  return await manageRequest(tenant, endpoint, "/session/passkey", {
    method: "POST",
    body: assertion,
  });
}

/**
 * Sets a forgotten password, proven by a passkey, and signs the person in.
 *
 * One request for both, because they are one gesture: the passkey that proves who
 * the person is also opens the session that follows.
 */
export async function recoverPassword(
  tenant: string,
  endpoint: string,
  recovery: {
    readonly password: string;
    readonly assertion: AuthenticationResponseJSON;
  },
): Promise<{ user: ManagementView["user"] }> {
  return await manageRequest(tenant, endpoint, "/password-recovery", {
    method: "POST",
    body: recovery,
  });
}

/** The signed-in person's account, as the Account security section shows it. */
export interface AccountView {
  readonly user: {
    readonly displayName: string;
    readonly username: string;
  };
  /** The tenant the account belongs to, which is how far its credentials reach. */
  readonly tenant: { readonly name: string };
  /** False for a persona or an account without a password, which hold no passkeys. */
  readonly canManageCredentials: boolean;
  readonly passkeys: readonly PasskeyView[];
}

/** Reads the signed-in person's account. */
export async function readAccount(
  tenant: string,
  endpoint: string,
): Promise<AccountView> {
  return await manageRequest<AccountView>(tenant, endpoint, "/account");
}

/** Begins registering a passkey, confirming the current password. */
export async function beginAccountPasskeyRegistration(
  tenant: string,
  endpoint: string,
  password: string,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return await manageRequest(tenant, endpoint, "/passkeys/options", {
    method: "POST",
    body: { password },
  });
}

/** Stores the passkey the browser has just created. */
export async function completeAccountPasskeyRegistration(
  tenant: string,
  endpoint: string,
  registration: PasskeyRegistration,
): Promise<PasskeyView> {
  const { passkey } = await manageRequest<{ readonly passkey: PasskeyView }>(
    tenant,
    endpoint,
    "/passkeys",
    { method: "POST", body: registration },
  );
  return passkey;
}

/** Removes one of the signed-in person's passkeys, confirming the current password. */
export async function removeAccountPasskey(
  tenant: string,
  endpoint: string,
  removal: PasskeyRemoval,
): Promise<void> {
  await manageRequest<void>(
    tenant,
    endpoint,
    `/passkeys/${encodeURIComponent(removal.passkeyId)}`,
    { method: "DELETE", body: { password: removal.password } },
  );
}

/**
 * Begins a passkey confirmation of a password change, offering only the signed-in
 * person's own passkeys.
 */
export async function requestPasswordChangePasskeyOptions(
  tenant: string,
  endpoint: string,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return await manageRequest(tenant, endpoint, "/password/passkey-options", {
    method: "POST",
  });
}

/**
 * Changes the signed-in person's password. Their other management sessions end; this
 * one carries on.
 */
export async function changePassword(
  tenant: string,
  endpoint: string,
  body: PasswordChangeBody,
): Promise<void> {
  await manageRequest<void>(tenant, endpoint, "/password", {
    method: "POST",
    body,
  });
}

/** What an invitation link offers, as the invitation page shows it. */
export interface InvitationDetails {
  readonly username: string;
  readonly displayName: string;
  readonly expiresAt: string;
  /** The tenant the account belongs to: an invitation names no endpoint. */
  readonly tenantName: string;
}

/**
 * Reads what an invitation link is for, without spending it.
 *
 * The token goes in a request body rather than the URL, for the reason it sits in
 * the link's fragment: a body is not written to access logs.
 */
export async function readInvitation(
  tenant: string,
  token: string,
): Promise<InvitationDetails> {
  return await request<InvitationDetails>(
    `${tenantBase(tenant)}/invitation/details`,
    { method: "POST", body: { token } },
  );
}

/** Spends an invitation link, setting the account's password. */
export async function acceptInvitation(
  tenant: string,
  token: string,
  password: string,
): Promise<{ readonly username: string }> {
  return await request<{ readonly username: string }>(
    `${tenantBase(tenant)}/invitation/accept`,
    { method: "POST", body: { token, password } },
  );
}

/** A registration request, as the portal reads it back. */
export interface PortalRequestView {
  readonly id: string;
  readonly status: "pending" | "approved" | "rejected";
  readonly name: string;
  readonly requestedScopes: readonly string[];
  readonly redirectUris: readonly string[];
  readonly submittedAt: string;
  readonly decidedAt: string | null;
  readonly decisionNote: string | null;
}

/** What the developer portal needs to know about its endpoint before a request. */
export interface PortalView {
  /** Decides which scopes a request starts with. */
  readonly endpointKind: "smart" | "oauth";
}

/**
 * Reads the portal's endpoint. Refused with a 404 when the endpoint takes no
 * self-serve requests. Not `{iss}/apps` itself, which is the portal page.
 */
export async function readPortal(
  tenant: string,
  endpoint: string,
): Promise<PortalView> {
  return await request<PortalView>(
    `${issuerBase(tenant, endpoint)}/apps/endpoint`,
  );
}

/** Files a registration request. The tracking token is returned once. */
export async function submitClientRequest(
  tenant: string,
  endpoint: string,
  payload: unknown,
): Promise<{
  readonly request: PortalRequestView;
  readonly trackingToken: string;
}> {
  return await request(`${issuerBase(tenant, endpoint)}/apps/requests`, {
    method: "POST",
    body: payload,
  });
}

/** Reads a request's state, presenting the tracking token. */
export async function readClientRequest(
  tenant: string,
  endpoint: string,
  requestId: string,
  trackingToken: string,
): Promise<{
  readonly request: PortalRequestView;
  readonly clientId?: string;
  readonly issuer?: string;
  readonly wellKnown?: string;
}> {
  // The token travels in the `Authorization` header rather than the URL, so it does not
  // end up in browser history or a server access log.
  return await request(
    `${issuerBase(tenant, endpoint)}/apps/requests/${encodeURIComponent(requestId)}`,
    { headers: { authorization: `Bearer ${trackingToken}` } },
  );
}
