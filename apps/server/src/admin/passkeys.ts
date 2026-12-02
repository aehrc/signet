/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Registering, listing, removing and signing in with a passkey.
 *
 * Six routes, and the shape of the feature is in how they are paired. Each ceremony
 * takes two requests: one that mints a challenge and one that spends it. Everything
 * that decides whether the ceremony is allowed to happen at all is checked at the
 * first - the password, the ten-per-account cap - so the second has only the
 * cryptography left to judge. That is why the verify routes ask for no password: the
 * challenge they consume could only have been minted by somebody who supplied one,
 * and asking twice for the same decision would spend a user gesture on a request
 * that was already doomed or already allowed.
 *
 * **What refuses, and how loudly.** The management routes are behind a session and
 * may say plainly what went wrong: a wrong password carries a flag the dialog acts
 * on. The sign-in routes are unauthenticated and say nothing at all - an unknown
 * credential, a disabled account, a replayed challenge, a counter that suggests a
 * clone and a signature that does not verify are one sentence, the same sentence the
 * password sign-in gives. The distinction lives in the audit trail, which is where a
 * person who is entitled to it can read it.
 *
 * **The ceremonies themselves are shared** with end users' passkeys, in
 * `../security/webauthn.ts`: the relying party, the options and the verification are
 * the same for every account, and only the rows and the audit events differ.
 *
 * Author: John Grimes
 */

import {
  passkeyAuthenticationSchema,
  passkeyPasswordSchema,
  passkeyRegistrationSchema,
} from "@signet/contracts";
import {
  MAX_PASSKEYS_PER_ACCOUNT,
  passkeyCapReached,
  passkeyName,
} from "@signet/core";
import {
  consumeAdminPasskeyChallenge,
  createAdminPasskeyChallenge,
  findAdminPasskeyByCredentialId,
  insertAdminPasskey,
  listAdminPasskeys,
  recordAdminPasskeyUse,
  removeAdminPasskey,
  verifyPassword,
} from "@signet/db";

import {
  adminErrorBody,
  refuseAdminRequest,
  statusForAdminError,
} from "./errors.js";
import { parseBody } from "./requestBody.js";
import {
  establishAdminSession,
  recordAuthenticationEvent,
  refuseSignIn,
} from "./session.js";
import { passkeyView } from "./views.js";
import { requestMetadata } from "../http/requestMeta.js";
import {
  passkeyAuthenticationOptions,
  passkeyChallengeExpiry,
  passkeyRegistrationOptions,
  verifyPasskeyAssertion,
  verifyPasskeyRegistration,
} from "../security/webauthn.js";

import type { AdminPrincipal, AdminUserPrincipal } from "./principal.js";
import type { ServerContext, SignetEnvironment } from "../context.js";
import type { Context } from "hono";

/**
 * Narrows the caller to a person, or answers 403.
 *
 * A personal access token is refused on every one of these routes. A token is not
 * the account owner, holds no password to confirm with, and belongs to one tenant
 * while a passkey belongs to a person - so there is nothing coherent for it to do
 * here, and the safe answer to "nothing coherent" is no.
 */
function requirePerson(
  c: Context<SignetEnvironment>,
): AdminUserPrincipal | Response {
  const principal: AdminPrincipal = c.get("principal");
  if (principal.kind !== "admin-user") {
    return refuseAdminRequest(
      c,
      "forbidden",
      "Passkeys are managed by the person who owns the account, in a browser session",
    );
  }
  return principal;
}

/** The refusal a wrong password gets, flagged so the dialog can say which it was. */
function refusePassword(c: Context<SignetEnvironment>) {
  return c.json(
    {
      ...adminErrorBody("unauthenticated", "That password was not accepted"),
      passwordRejected: true,
    },
    statusForAdminError("unauthenticated"),
  );
}

/**
 * The caller, once they have re-entered their password.
 *
 * Both operations that change the passkey list begin this way, and sharing the
 * preamble is what keeps them from drifting: a route that checked the principal but
 * forgot the password, or checked the password after doing the work, would look
 * almost identical to this and be a different thing entirely.
 *
 * @param c - The request being answered.
 * @returns The signed-in person, or the response to refuse with.
 */
async function personWithPassword(
  c: Context<SignetEnvironment>,
): Promise<AdminUserPrincipal | Response> {
  const principal = requirePerson(c);
  if (principal instanceof Response) {
    return principal;
  }
  const body = await parseBody(c, passkeyPasswordSchema);
  if (body instanceof Response) {
    return body;
  }
  if (!(await verifyPassword(body.password, principal.user.passwordHash))) {
    return refusePassword(c);
  }
  return principal;
}

/**
 * Handles `GET /api/v1/account/passkeys`: the caller's own passkeys.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeyListHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const principal = requirePerson(c);
    if (principal instanceof Response) {
      return principal;
    }

    const passkeys = await listAdminPasskeys(context.db, principal.user.id);
    return c.json({ passkeys: passkeys.map(passkeyView) });
  };
}

/**
 * Handles `POST /api/v1/account/passkeys/options`: begins a registration.
 *
 * The password is checked and the cap tested before a challenge is minted, so a
 * refused request leaves no row behind and no browser prompt is raised for a
 * ceremony that could not have been stored.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeyRegistrationOptionsHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const principal = await personWithPassword(c);
    if (principal instanceof Response) {
      return principal;
    }

    const existing = await listAdminPasskeys(context.db, principal.user.id);
    if (passkeyCapReached(existing.length)) {
      return refuseAdminRequest(
        c,
        "conflict",
        `This account already holds ${String(MAX_PASSKEYS_PER_ACCOUNT)} passkeys, which is the limit. Remove one before adding another.`,
      );
    }

    const options = await passkeyRegistrationOptions(
      context.config.publicUrl,
      {
        id: principal.user.id,
        name: principal.user.email,
        displayName: principal.user.displayName,
      },
      existing,
    );

    await createAdminPasskeyChallenge(context.db, {
      challenge: options.challenge,
      purpose: "registration",
      adminUserId: principal.user.id,
      expiresAt: passkeyChallengeExpiry(context.clock()),
    });

    return c.json(options);
  };
}

/**
 * Handles `POST /api/v1/account/passkeys`: completes a registration.
 *
 * The challenge is spent during verification and must have been minted for the
 * caller; see `verifyPasskeyRegistration`.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeyRegisterHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const principal = requirePerson(c);
    if (principal instanceof Response) {
      return principal;
    }
    const body = await parseBody(c, passkeyRegistrationSchema);
    if (body instanceof Response) {
      return body;
    }

    const credential = await verifyPasskeyRegistration(
      context.config.publicUrl,
      body.response,
      async (challenge) => {
        const consumed = await consumeAdminPasskeyChallenge(
          context.db,
          challenge,
          "registration",
          context.clock(),
        );
        return consumed?.adminUserId === principal.user.id;
      },
    );

    if (credential === undefined) {
      return refuseAdminRequest(
        c,
        "invalid_request",
        "That passkey could not be registered. Start again from the passkey list.",
      );
    }

    const existing = await listAdminPasskeys(context.db, principal.user.id);
    const stored = await insertAdminPasskey(context.db, {
      ...credential,
      adminUserId: principal.user.id,
      name: passkeyName(body.name, existing.length),
    });

    if (!stored.ok) {
      // Both refusals are races against the options request that permitted this
      // one: another ceremony filled the account, or this authenticator was
      // registered in between. Neither is worth distinguishing to the caller.
      return refuseAdminRequest(
        c,
        "invalid_request",
        "That passkey could not be registered. Start again from the passkey list.",
      );
    }

    await recordAuthenticationEvent(
      context,
      requestMetadata(context, c),
      principal.user,
      "admin.passkey-registered",
      { passkeyId: stored.passkey.id, name: stored.passkey.name },
    );

    return c.json({ passkey: passkeyView(stored.passkey) }, 201);
  };
}

/**
 * Handles `DELETE /api/v1/account/passkeys/:passkeyId`: removes one.
 *
 * The password is confirmed first, and the removal is scoped to the caller's own
 * account in the statement - so another person's identifier is simply not found, and
 * the answer does not disclose that it exists.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeyRemoveHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const principal = await personWithPassword(c);
    if (principal instanceof Response) {
      return principal;
    }

    const passkeyId = c.req.param("passkeyId") ?? "";
    const removed = await removeAdminPasskey(
      context.db,
      principal.user.id,
      passkeyId,
    );
    if (!removed) {
      return refuseAdminRequest(
        c,
        "not_found",
        "No such passkey on this account",
      );
    }

    await recordAuthenticationEvent(
      context,
      requestMetadata(context, c),
      principal.user,
      "admin.passkey-removed",
      { passkeyId },
    );

    return c.body(null, 204);
  };
}

/**
 * Handles `POST /api/v1/session/passkey-options`: begins a sign-in.
 *
 * `allowCredentials` is left empty deliberately. The browser asks the person which
 * passkey to use, so no identifier is typed and the server is never asked "does this
 * email have a passkey?" - a question whose honest answer enumerates accounts.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeySignInOptionsHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const options = await passkeyAuthenticationOptions(
      context.config.publicUrl,
    );

    await createAdminPasskeyChallenge(context.db, {
      challenge: options.challenge,
      purpose: "authentication",
      adminUserId: null,
      expiresAt: passkeyChallengeExpiry(context.clock()),
    });

    return c.json(options);
  };
}

/**
 * Handles `POST /api/v1/session/passkey`: completes a sign-in.
 *
 * The ceremony and the policy are `verifyPasskeyAssertion`'s. No TOTP is asked for,
 * whatever the account has enrolled: the authenticator verified its user, which is
 * the second factor.
 *
 * @param context - The server's dependencies.
 */
export function adminPasskeySignInHandler(context: ServerContext) {
  return async (c: Context<SignetEnvironment>) => {
    const metadata = requestMetadata(context, c);
    const body = await parseBody(c, passkeyAuthenticationSchema);
    if (body instanceof Response) {
      return body;
    }

    const outcome = await verifyPasskeyAssertion(
      {
        publicUrl: context.config.publicUrl,
        find: (credentialId) =>
          findAdminPasskeyByCredentialId(context.db, credentialId),
        accountDisabled: (user) => user.disabledAt !== null,
        spendChallenge: async (challenge) =>
          (await consumeAdminPasskeyChallenge(
            context.db,
            challenge,
            "authentication",
            context.clock(),
          )) !== undefined,
        recordUse: (passkeyId, counter) =>
          recordAdminPasskeyUse(
            context.db,
            passkeyId,
            counter,
            context.clock(),
          ),
      },
      body,
    );

    if (!outcome.ok) {
      // Every refusal gets the one sentence; the reason is for the audit trail.
      await recordAuthenticationEvent(
        context,
        metadata,
        outcome.user,
        "admin.login-failed",
        { method: "passkey", reason: outcome.reason },
      );
      return refuseSignIn(c);
    }

    return await establishAdminSession(context, c, outcome.user, metadata, {
      method: "passkey",
    });
  };
}
