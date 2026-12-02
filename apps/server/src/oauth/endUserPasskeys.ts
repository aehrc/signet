/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * End users' passkeys, and what a person can do to their own credentials.
 *
 * The routes behind the management page's "Account security" section, and the
 * unauthenticated ones a passkey sign-in and a forgotten-password recovery begin and
 * end with. The authorization flow's passkey sign-in is in `./interaction.ts`, beside
 * the password one, and both share the check in `./endUserAuthentication.ts`.
 *
 * An account belongs to the tenant, so its password and passkeys are the same at every
 * endpoint it has access to: managing them at one endpoint manages them at all. Only
 * an endpoint that checks local passwords offers any of this, and only an account
 * with a password - not a persona - may hold passkeys; both rules are
 * `credentialManagementRefusal` in `@signet/core`, which the page also reads.
 *
 * **What refuses, and how loudly**, follows the console's passkeys. Behind a session
 * the routes may say plainly what went wrong, and a wrong password or a passkey that
 * did not verify carries a flag the page acts on. The unauthenticated routes say one
 * sentence for every credential failure, and the distinction is in the audit trail.
 *
 * **Re-verification.** Changing the passkey list asks for the current password, as the
 * console does. Changing the password asks for the current password or, in its place,
 * a fresh passkey gesture over a challenge bound to the signed-in account. Recovering
 * a forgotten password asks for a passkey alone: one request carrying the new
 * password and the assertion, so recovery costs one gesture and signs the person in.
 *
 * **Sessions.** Replacing a password ends every other management session the account
 * holds, at every endpoint - whoever held the old password may hold one anywhere. A
 * change keeps the session it was made from; a recovery, made by somebody with no
 * session, ends them all and opens a new one. Tokens and consents are untouched.
 *
 * Author: John Grimes
 */

import {
  passkeyPasswordSchema,
  passkeyRegistrationSchema,
  passwordChangeSchema,
  passwordRecoverySchema,
} from "@signet/contracts";
import {
  CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES,
  credentialManagementRefusal,
  MAX_PASSKEYS_PER_ACCOUNT,
  passkeyCapReached,
  passkeyName,
  passwordChangeProof,
} from "@signet/core";
import {
  createEndUserPasskeyChallenge,
  hashPassword,
  insertEndUserPasskey,
  listEndUserPasskeys,
  removeEndUserPasskey,
  revokeEndUserSessionsFor,
  setEndUserPasswordHash,
  verifyPassword,
  withTenantScope,
} from "@signet/db";

import { recordEndUserEvent } from "./endUserAudit.js";
import {
  endUserChallengeSpender,
  passkeysUnavailable,
  signInEndUserWithPasskey,
  verifyEndUserPasskey,
} from "./endUserAuthentication.js";
import { readEndUserBody } from "./endUserBody.js";
import {
  authenticateManageSession,
  openManageSession,
  recordManageSignInFailure,
} from "./manage.js";
import { passkeyView } from "../admin/views.js";
import { requestMetadata } from "../http/requestMeta.js";
import {
  passkeyAuthenticationOptions,
  passkeyChallengeExpiry,
  passkeyRegistrationOptions,
  verifyPasskeyRegistration,
} from "../security/webauthn.js";

import type { EndUserSignInRefusal } from "./endUserAuthentication.js";
import type {
  ResolvedIssuerContext,
  ServerContext,
  SignetEnvironment,
} from "../context.js";
import type { RequestMetadata } from "../http/requestMeta.js";
import type { AuditAction, AuthenticatedEndUser } from "@signet/db";
import type { Context } from "hono";
import type { ZodType } from "zod";

/** A signed-in account that may manage its credentials, with the hash to check. */
interface CredentialHolder extends AuthenticatedEndUser {
  readonly passwordHash: string;
}

/** Answers a refusal decided elsewhere. */
function answer(c: Context<SignetEnvironment>, refusal: EndUserSignInRefusal) {
  return c.json(refusal.body, refusal.status);
}

/** Answers in the OAuth error shape the management page reads. */
function refuse(
  c: Context<SignetEnvironment>,
  status: 400 | 401 | 404 | 409,
  error: string,
  description: string,
  flags: Record<string, true> = {},
) {
  return c.json({ error, error_description: description, ...flags }, status);
}

/** The refusal a wrong current password gets, flagged so the page can say which. */
function refusePassword(c: Context<SignetEnvironment>) {
  return refuse(c, 401, "invalid_request", "That password was not accepted", {
    passwordRejected: true,
  });
}

/**
 * The signed-in account, once it is known to be one that may manage credentials.
 *
 * Every route that changes a credential begins this way. Refused with the rule's own
 * sentence for a persona, an account with no password, or an endpoint that does not
 * check local passwords.
 *
 * @param c - The request.
 * @param context - The server's dependencies.
 * @param issuerContext - The endpoint the request arrived at.
 * @returns The holder, or the response to refuse with.
 */
async function credentialHolder(
  c: Context<SignetEnvironment>,
  context: ServerContext,
  issuerContext: ResolvedIssuerContext,
): Promise<CredentialHolder | Response> {
  const authenticated = await authenticateManageSession(
    c,
    context,
    issuerContext,
  );
  if (authenticated instanceof Response) {
    return authenticated;
  }
  const { user } = authenticated;
  const refusal = credentialManagementRefusal({
    authMode: issuerContext.endpoint.authMode,
    isPersona: user.isPersona,
    hasPassword: user.passwordHash !== null,
  });
  // The second condition restates the rule's own for the type checker, which cannot
  // see that "no-password" is how a null hash is refused.
  if (refusal !== undefined || user.passwordHash === null) {
    return refuse(
      c,
      400,
      "invalid_request",
      CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES[refusal ?? "no-password"],
    );
  }
  return { ...authenticated, passwordHash: user.passwordHash };
}

/**
 * The credential holder, once they have re-entered their password.
 *
 * Both operations that change the passkey list begin this way, as the console's do:
 * the password is checked before anything else happens.
 *
 * @param c - The request.
 * @param context - The server's dependencies.
 * @param issuerContext - The endpoint the request arrived at.
 * @returns The holder, or the response to refuse with.
 */
async function holderWithPassword(
  c: Context<SignetEnvironment>,
  context: ServerContext,
  issuerContext: ResolvedIssuerContext,
): Promise<CredentialHolder | Response> {
  const request = await holderRequest(
    c,
    context,
    issuerContext,
    passkeyPasswordSchema,
  );
  if (request instanceof Response) {
    return request;
  }
  return (await verifyPassword(request.body.password, request.passwordHash))
    ? request
    : refusePassword(c);
}

/** A credential holder's request, with its body validated. */
type HolderRequest<T> = CredentialHolder & { readonly body: T };

/**
 * The credential holder and the body they sent, in that order.
 *
 * The session and the account's eligibility are checked before the body is read, so
 * a request that could never be honoured is refused for that reason rather than for
 * its shape.
 *
 * @param c - The request.
 * @param context - The server's dependencies.
 * @param issuerContext - The endpoint the request arrived at.
 * @param schema - The contract the body must satisfy.
 * @returns The holder with the body, or the response to refuse with.
 */
async function holderRequest<T>(
  c: Context<SignetEnvironment>,
  context: ServerContext,
  issuerContext: ResolvedIssuerContext,
  schema: ZodType<T>,
): Promise<HolderRequest<T> | Response> {
  const holder = await credentialHolder(c, context, issuerContext);
  if (holder instanceof Response) {
    return holder;
  }
  const body = await readEndUserBody(c, schema);
  return body instanceof Response ? body : { ...holder, body };
}

/** Records an event the account holder did to their own account. */
async function recordHolderEvent(
  context: ServerContext,
  issuerContext: ResolvedIssuerContext,
  metadata: RequestMetadata,
  holder: Pick<AuthenticatedEndUser, "user">,
  action: AuditAction,
  detail: Record<string, unknown>,
): Promise<void> {
  await recordEndUserEvent(context, issuerContext, metadata, {
    action,
    target: { type: "end-user", id: holder.user.id },
    detail,
    endUserId: holder.user.id,
    displayName: holder.user.displayName,
  });
}

/**
 * Replaces an account's password and ends its other management sessions.
 *
 * One transaction, so a password is never replaced while the sessions opened under the
 * old one survive.
 *
 * @param context - The server's dependencies.
 * @param issuerContext - The endpoint the request arrived at.
 * @param endUserId - Whose password to replace.
 * @param password - The new password, in clear; only its hash is stored.
 * @param keepSessionId - The session the change was made from, when there is one.
 * @returns How many sessions were ended.
 */
async function replacePassword(
  context: ServerContext,
  issuerContext: ResolvedIssuerContext,
  endUserId: string,
  password: string,
  keepSessionId?: string,
): Promise<number> {
  const passwordHash = await hashPassword(password);
  return await withTenantScope(
    context.db,
    issuerContext.scope,
    async (bound) => {
      await setEndUserPasswordHash(bound, endUserId, passwordHash);
      return await revokeEndUserSessionsFor(
        bound,
        endUserId,
        context.clock(),
        keepSessionId,
      );
    },
  );
}

/**
 * Handles `POST {iss}/passkey/options`: begins a passkey sign-in.
 *
 * Unauthenticated, and used by the authorization page, the management page and
 * password recovery alike. The challenge is bound to this endpoint and to nobody: a
 * discoverable credential names its account only when the assertion arrives.
 *
 * @param context - The server's dependencies.
 */
export function endUserPasskeyOptionsHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const unavailable = passkeysUnavailable(issuerContext.endpoint);
    if (unavailable !== undefined) {
      return answer(c, unavailable);
    }

    const options = await passkeyAuthenticationOptions(
      context.config.publicUrl,
    );
    await withTenantScope(context.db, issuerContext.scope, (bound) =>
      createEndUserPasskeyChallenge(bound, {
        challenge: options.challenge,
        purpose: "authentication",
        endUserId: null,
        expiresAt: passkeyChallengeExpiry(context.clock()),
      }),
    );

    c.header("Cache-Control", "no-store");
    return c.json(options);
  };
}

/**
 * Handles `POST {iss}/manage/session/passkey`: signs in to the management page.
 *
 * The body is the browser's `AuthenticationResponseJSON`. Answered exactly as a
 * password sign-in at `POST {iss}/manage/session` is.
 *
 * @param context - The server's dependencies.
 */
export function manageSignInWithPasskeyHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const metadata = requestMetadata(context, c);

    const signedIn = await signInEndUserWithPasskey({
      context,
      issuerContext,
      assertion: await c.req.json().catch(() => null),
      recordFailure: (reason, user) =>
        recordManageSignInFailure(
          context,
          issuerContext,
          metadata,
          { reason, method: "passkey" },
          user,
        ),
    });
    if (!signedIn.ok) {
      return answer(c, signedIn);
    }
    return await openManageSession(
      c,
      context,
      issuerContext,
      metadata,
      signedIn.user,
      { method: "passkey" },
    );
  };
}

/**
 * Handles `POST {iss}/manage/password-recovery`: recovers a forgotten password.
 *
 * The body carries the new password and an assertion over a challenge from
 * `POST {iss}/passkey/options`. The password is validated with the body, before the
 * assertion is verified, so a password that is too short does not spend the
 * challenge. Once the passkey verifies, the password is replaced, every management
 * session the account holds is ended, and a new one is opened for the caller.
 *
 * @param context - The server's dependencies.
 */
export function managePasswordRecoveryHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const metadata = requestMetadata(context, c);
    const body = await readEndUserBody(c, passwordRecoverySchema);
    if (body instanceof Response) {
      return body;
    }

    const signedIn = await signInEndUserWithPasskey({
      context,
      issuerContext,
      assertion: body.assertion,
      recordFailure: (reason, user) =>
        recordManageSignInFailure(
          context,
          issuerContext,
          metadata,
          { reason, method: "passkey", purpose: "password-recovery" },
          user,
        ),
    });
    if (!signedIn.ok) {
      return answer(c, signedIn);
    }
    const { user } = signedIn;
    const refusal = credentialManagementRefusal({
      authMode: issuerContext.endpoint.authMode,
      isPersona: user.isPersona,
      hasPassword: user.passwordHash !== null,
    });
    if (refusal !== undefined) {
      return refuse(
        c,
        400,
        "invalid_request",
        CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES[refusal],
      );
    }

    const sessionsEnded = await replacePassword(
      context,
      issuerContext,
      user.id,
      body.password,
    );
    await recordHolderEvent(
      context,
      issuerContext,
      metadata,
      { user },
      "end-user.password-recovered",
      { method: "passkey", sessionsEnded },
    );

    return await openManageSession(c, context, issuerContext, metadata, user, {
      method: "passkey",
    });
  };
}

/**
 * Handles `GET {iss}/manage/account`: the account, and its passkeys.
 *
 * `canManageCredentials` is the rule every credential route below applies, so the
 * page offers exactly what the server will accept.
 *
 * @param context - The server's dependencies.
 */
export function manageAccountHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const session = await authenticateManageSession(c, context, issuerContext);
    if (session instanceof Response) {
      return session;
    }
    const { user } = session;

    const passkeys = await withTenantScope(
      context.db,
      issuerContext.scope,
      (bound) => listEndUserPasskeys(bound, user.id),
    );

    c.header("Cache-Control", "no-store");
    return c.json({
      user: { displayName: user.displayName, username: user.username },
      tenant: { name: issuerContext.tenant.name },
      canManageCredentials:
        credentialManagementRefusal({
          authMode: issuerContext.endpoint.authMode,
          isPersona: user.isPersona,
          hasPassword: user.passwordHash !== null,
        }) === undefined,
      passkeys: passkeys.map(passkeyView),
    });
  };
}

/**
 * Handles `POST {iss}/manage/passkeys/options`: begins a registration.
 *
 * The password is checked and the cap tested before a challenge is minted, so a
 * refused request leaves no row behind and raises no browser prompt. The credential
 * is labelled with the username and the tenant's name, because the relying party is
 * shared by every tenant and a person with accounts in two of them would otherwise
 * see two identical entries in their browser's picker.
 *
 * @param context - The server's dependencies.
 */
export function managePasskeyRegistrationOptionsHandler(
  context: ServerContext,
) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const holder = await holderWithPassword(c, context, issuerContext);
    if (holder instanceof Response) {
      return holder;
    }
    const { user } = holder;

    const existing = await withTenantScope(
      context.db,
      issuerContext.scope,
      (bound) => listEndUserPasskeys(bound, user.id),
    );
    if (passkeyCapReached(existing.length)) {
      return refuse(
        c,
        409,
        "conflict",
        `This account already holds ${String(MAX_PASSKEYS_PER_ACCOUNT)} passkeys, which is the limit. Remove one before adding another.`,
      );
    }

    const options = await passkeyRegistrationOptions(
      context.config.publicUrl,
      {
        id: user.id,
        name: `${user.username} (${issuerContext.tenant.name})`,
        displayName: user.displayName,
      },
      existing,
    );
    await withTenantScope(context.db, issuerContext.scope, (bound) =>
      createEndUserPasskeyChallenge(bound, {
        challenge: options.challenge,
        purpose: "registration",
        endUserId: user.id,
        expiresAt: passkeyChallengeExpiry(context.clock()),
      }),
    );

    c.header("Cache-Control", "no-store");
    return c.json(options);
  };
}

/**
 * Handles `POST {iss}/manage/passkeys`: completes a registration.
 *
 * No password: the challenge this consumes could only have been minted behind one,
 * and it must have been minted for the caller at this endpoint.
 *
 * @param context - The server's dependencies.
 */
export function managePasskeyRegisterHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const metadata = requestMetadata(context, c);
    const holder = await holderRequest(
      c,
      context,
      issuerContext,
      passkeyRegistrationSchema,
    );
    if (holder instanceof Response) {
      return holder;
    }
    const { user, body } = holder;

    const credential = await verifyPasskeyRegistration(
      context.config.publicUrl,
      body.response,
      endUserChallengeSpender(context, issuerContext, "registration", user.id),
    );
    const stored =
      credential === undefined
        ? undefined
        : await withTenantScope(
            context.db,
            issuerContext.scope,
            async (bound) => {
              const existing = await listEndUserPasskeys(bound, user.id);
              return await insertEndUserPasskey(bound, {
                ...credential,
                endUserId: user.id,
                name: passkeyName(body.name, existing.length),
              });
            },
          );

    if (stored === undefined || !stored.ok) {
      // A ceremony that did not verify, or one that lost a race against the options
      // request that permitted it - another filled the account, or this authenticator
      // was registered in between. None is worth distinguishing to the caller.
      return refuse(
        c,
        400,
        "invalid_request",
        "That passkey could not be registered. Start again from the passkey list.",
      );
    }

    await recordHolderEvent(
      context,
      issuerContext,
      metadata,
      holder,
      "end-user.passkey-registered",
      { passkeyId: stored.passkey.id, name: stored.passkey.name },
    );
    return c.json({ passkey: passkeyView(stored.passkey) }, 201);
  };
}

/**
 * Handles `DELETE {iss}/manage/passkeys/:passkeyId`: removes one.
 *
 * The password is confirmed first, and the removal is scoped to the caller's own
 * account in the statement - so another account's identifier is not found, and the
 * answer does not disclose that it exists.
 *
 * @param context - The server's dependencies.
 */
export function managePasskeyRemoveHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const metadata = requestMetadata(context, c);
    const holder = await holderWithPassword(c, context, issuerContext);
    if (holder instanceof Response) {
      return holder;
    }

    const passkeyId = c.req.param("passkeyId") ?? "";
    const removed = await withTenantScope(
      context.db,
      issuerContext.scope,
      (bound) => removeEndUserPasskey(bound, holder.user.id, passkeyId),
    );
    if (!removed) {
      return refuse(c, 404, "not_found", "No such passkey on this account");
    }

    await recordHolderEvent(
      context,
      issuerContext,
      metadata,
      holder,
      "end-user.passkey-removed",
      { passkeyId },
    );
    return c.body(null, 204);
  };
}

/**
 * Handles `POST {iss}/manage/password/passkey-options`: begins a reverification.
 *
 * For a signed-in person who would rather use a passkey than type their current
 * password. The challenge is bound to the account, and `allowCredentials` names the
 * account's passkeys - there is nothing to enumerate for somebody already signed in.
 *
 * @param context - The server's dependencies.
 */
export function managePasswordPasskeyOptionsHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const holder = await credentialHolder(c, context, issuerContext);
    if (holder instanceof Response) {
      return holder;
    }

    const passkeys = await withTenantScope(
      context.db,
      issuerContext.scope,
      (bound) => listEndUserPasskeys(bound, holder.user.id),
    );
    if (passkeys.length === 0) {
      return refuse(
        c,
        400,
        "invalid_request",
        "This account has no passkeys. Confirm the change with your current password instead.",
      );
    }

    const options = await passkeyAuthenticationOptions(
      context.config.publicUrl,
      passkeys,
    );
    await withTenantScope(context.db, issuerContext.scope, (bound) =>
      createEndUserPasskeyChallenge(bound, {
        challenge: options.challenge,
        purpose: "reverification",
        endUserId: holder.user.id,
        expiresAt: passkeyChallengeExpiry(context.clock()),
      }),
    );

    c.header("Cache-Control", "no-store");
    return c.json(options);
  };
}

/**
 * Handles `POST {iss}/manage/password`: changes the password while signed in.
 *
 * Proved with the current password or with one of the account's passkeys, over a
 * reverification challenge minted for this account - exactly one of the two. Every
 * other management session the account holds is ended, at every endpoint; the one the
 * change was made from is kept.
 *
 * @param context - The server's dependencies.
 */
export function managePasswordChangeHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const issuerContext = c.get("issuer");
    const metadata = requestMetadata(context, c);
    const request = await holderRequest(
      c,
      context,
      issuerContext,
      passwordChangeSchema,
    );
    if (request instanceof Response) {
      return request;
    }
    // The contract has already refused a body carrying neither proof or both; this
    // reads which one it carries.
    const proof = passwordChangeProof(request.body);
    if (proof === undefined) {
      return refuse(
        c,
        400,
        "invalid_request",
        "Supply either the current password or a passkey, not both",
      );
    }

    if (proof.method === "password") {
      if (
        !(await verifyPassword(proof.currentPassword, request.passwordHash))
      ) {
        return refusePassword(c);
      }
    } else {
      const verified = await verifyEndUserPasskey({
        context,
        issuerContext,
        assertion: proof.assertion,
        purpose: "reverification",
        boundTo: request.user.id,
      });
      if (!verified.ok) {
        return refuse(
          c,
          401,
          "invalid_request",
          "That passkey was not accepted",
          { passkeyRejected: true },
        );
      }
    }

    const sessionsEnded = await replacePassword(
      context,
      issuerContext,
      request.user.id,
      request.body.password,
      request.session.id,
    );
    await recordHolderEvent(
      context,
      issuerContext,
      metadata,
      request,
      "end-user.password-changed",
      { method: proof.method, sessionsEnded },
    );
    return c.body(null, 204);
  };
}
