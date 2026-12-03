/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Passkeys on end users' accounts, and the challenges their ceremonies consume.
 *
 * Tenant-scoped, unlike the console's in `./adminPasskeys.ts`. An end user is an
 * account of one tenant, and every read here happens after the tenant has been
 * resolved from the issuer in the request path - so every function demands a bound
 * scope, and the isolation policies on both tables bind the same queries again inside
 * the database.
 *
 * A passkey belongs to the account rather than to an endpoint, as the password does,
 * so the functions that manage the list take a tenant scope. Sign-in takes an
 * endpoint scope, and resolves a credential only to an account with access to that
 * endpoint: the same rule the password sign-in applies through `findEndUserByUsername`.
 * A challenge is minted at one endpoint and spent only there.
 *
 * Two properties are the database's rather than the caller's, for the reasons
 * `./adminPasskeys.ts` gives: the ten-per-account cap is counted under a row lock on
 * the account, and a challenge is consumed by one `DELETE … RETURNING` that carries
 * every condition.
 *
 * Author: John Grimes
 */

import { MAX_PASSKEYS_PER_ACCOUNT } from "@signet/core";
import { and, asc, eq, gt, or, sql } from "drizzle-orm";

import { getEndUser } from "./endUsers.js";
import { isUniqueViolation } from "./errors.js";
import { firstRow, requireRow } from "./rows.js";
import { executorFor } from "./scope.js";
import { nowValue } from "./time.js";
import {
  endUserPasskeyChallenges,
  endUserPasskeys,
  endUsers,
} from "../schema/endpoints.js";

import type { PasskeyChallengePurpose } from "./adminPasskeys.js";
import type { Executor } from "./executor.js";
import type { BoundEndpointScope, BoundTenantScope } from "./scope.js";
import type {
  EndpointEndUser,
  EndUserPasskey,
  EndUserPasskeyChallenge,
  NewEndUserPasskey,
} from "../schema/endpoints.js";

/**
 * What an end user ceremony challenge was minted for.
 *
 * The console's two purposes, and a third: `reverification`, minted for a person who
 * is already signed in so that a passkey gesture can stand in for their current
 * password. Kept apart from `authentication` because the two admit different things -
 * one opens a session for whoever holds the credential, the other proves that the
 * person holding a session holds one of its account's passkeys.
 */
export type EndUserPasskeyChallengePurpose =
  PasskeyChallengePurpose | "reverification";

/** The caller-supplied half of a registered passkey. */
export type EndUserPasskeyInput = Pick<
  NewEndUserPasskey,
  "endUserId" | "credentialId" | "publicKey" | "counter" | "transports" | "name"
>;

/**
 * The outcome of a registration.
 *
 * A result rather than a thrown error, because both refusals are ordinary answers the
 * API turns into a status: the account is full, or the authenticator is already
 * registered somewhere.
 */
export type EndUserPasskeyInsert =
  | { readonly ok: true; readonly passkey: EndUserPasskey }
  | {
      readonly ok: false;
      readonly reason: "cap-reached" | "already-registered";
    };

/** A registered passkey, and its account as the scoped endpoint sees it. */
export interface EndUserPasskeyOwner {
  readonly passkey: EndUserPasskey;
  readonly user: EndpointEndUser;
}

/**
 * Lists an account's passkeys, oldest first.
 *
 * @param scope - The tenant the account belongs to.
 * @param endUserId - Whose passkeys to list.
 * @returns The passkeys, in the order they were added.
 */
export async function listEndUserPasskeys(
  scope: BoundTenantScope,
  endUserId: string,
): Promise<readonly EndUserPasskey[]> {
  return await executorFor(scope)
    .select({ passkey: endUserPasskeys })
    .from(endUserPasskeys)
    .innerJoin(endUsers, eq(endUsers.id, endUserPasskeys.endUserId))
    .where(
      and(
        eq(endUserPasskeys.endUserId, endUserId),
        eq(endUsers.tenantId, scope.tenantId),
      ),
    )
    .orderBy(asc(endUserPasskeys.createdAt), asc(endUserPasskeys.id))
    .then((rows) => rows.map((row) => row.passkey));
}

/**
 * Registers a passkey, refusing once the account is full.
 *
 * The account's row is locked before the count is taken, so two ceremonies completing
 * together are serialised rather than both counting nine. The work runs in a nested
 * transaction - a savepoint inside the scope's own - so that a duplicate credential,
 * which the unique index refuses, rolls back only this statement and leaves the
 * caller's transaction usable.
 *
 * @param scope - The tenant the account belongs to.
 * @param input - The credential as the ceremony reported it, and its name.
 * @returns The stored row, or why it was refused.
 */
export async function insertEndUserPasskey(
  scope: BoundTenantScope,
  input: EndUserPasskeyInput,
): Promise<EndUserPasskeyInsert> {
  try {
    return await executorFor(scope).transaction(async (savepoint) => {
      // Serialises concurrent registrations for one account. Nothing is written to
      // the row; the lock is the point.
      await savepoint
        .select({ id: endUsers.id })
        .from(endUsers)
        .where(
          and(
            eq(endUsers.id, input.endUserId),
            eq(endUsers.tenantId, scope.tenantId),
          ),
        )
        .for("update");

      const [held] = await savepoint
        .select({ count: sql<number>`count(*)::int` })
        .from(endUserPasskeys)
        .where(eq(endUserPasskeys.endUserId, input.endUserId));

      if ((held?.count ?? 0) >= MAX_PASSKEYS_PER_ACCOUNT) {
        return { ok: false, reason: "cap-reached" } as const;
      }

      const inserted = await savepoint
        .insert(endUserPasskeys)
        .values(input)
        .returning();
      return {
        ok: true,
        passkey: requireRow(inserted, "insert into end_user_passkeys"),
      } as const;
    });
  } catch (error) {
    if (isUniqueViolation(error, "end_user_passkeys_credential_id_unique")) {
      return { ok: false, reason: "already-registered" };
    }
    throw error;
  }
}

/**
 * Resolves a credential identifier to its passkey and an account with access to the
 * scoped endpoint.
 *
 * Answers nothing for a credential of another tenant, and for one whose account has no
 * access to this endpoint - the same answer an unregistered credential gets, which is
 * what lets sign-in refuse all three with one sentence. A disabled account is
 * returned: sign-in must be able to name that refusal in the audit trail, and the
 * decision is `decidePasskeySignIn`'s in `@signet/core`.
 *
 * @param scope - The endpoint being signed into.
 * @param credentialId - The base64url identifier the authenticator presented.
 * @returns The passkey and its owner, or nothing.
 */
export async function findEndUserPasskeyAtEndpoint(
  scope: BoundEndpointScope,
  credentialId: string,
): Promise<EndUserPasskeyOwner | undefined> {
  const [row] = await executorFor(scope)
    .select({ passkey: endUserPasskeys })
    .from(endUserPasskeys)
    .innerJoin(endUsers, eq(endUsers.id, endUserPasskeys.endUserId))
    .where(
      and(
        eq(endUserPasskeys.credentialId, credentialId),
        eq(endUsers.tenantId, scope.tenantId),
      ),
    )
    .limit(1);
  if (row === undefined) {
    return undefined;
  }

  // The access check is `getEndUser`'s, so it is the one the password sign-in uses
  // rather than a second join that could drift from it.
  const user = await getEndUser(scope, row.passkey.endUserId);
  return user === undefined ? undefined : { passkey: row.passkey, user };
}

/**
 * Records a successful use of a passkey.
 *
 * The counter condition is in the statement, mirroring `counterAccepted` in
 * `@signet/core`, so the write cannot be the one that accepts a counter the policy
 * would refuse.
 *
 * @param scope - The tenant the account belongs to.
 * @param passkeyId - The passkey that was presented.
 * @param counter - What the authenticator reported.
 * @param now - The instant to stamp. Defaults to the database's own clock.
 * @returns Whether the row was updated, which is false for a counter that stalled.
 */
export async function recordEndUserPasskeyUse(
  scope: BoundTenantScope,
  passkeyId: string,
  counter: number,
  now?: Date,
): Promise<boolean> {
  const updated = await executorFor(scope)
    .update(endUserPasskeys)
    .set({ counter, lastUsedAt: nowValue(now) })
    .where(
      and(
        eq(endUserPasskeys.id, passkeyId),
        or(
          eq(endUserPasskeys.counter, 0),
          gt(sql`${counter}`, endUserPasskeys.counter),
        ),
      ),
    )
    .returning({ id: endUserPasskeys.id });
  return updated.length > 0;
}

/**
 * Removes one of an account's passkeys.
 *
 * Scoped to the owner in the statement, so another account's identifier matches
 * nothing and the answer does not disclose that it exists.
 *
 * @param scope - The tenant the account belongs to.
 * @param endUserId - The account the passkey must belong to.
 * @param passkeyId - Which one to remove.
 * @returns Whether a row was removed, so removing twice is distinguishable.
 */
export async function removeEndUserPasskey(
  scope: BoundTenantScope,
  endUserId: string,
  passkeyId: string,
): Promise<boolean> {
  const removed = await executorFor(scope)
    .delete(endUserPasskeys)
    .where(
      and(
        eq(endUserPasskeys.id, passkeyId),
        eq(endUserPasskeys.endUserId, endUserId),
      ),
    )
    .returning({ id: endUserPasskeys.id });
  return removed.length > 0;
}

/** What a new end user ceremony challenge is made of. */
export interface EndUserPasskeyChallengeInput {
  /** The random value, base64url, as it will appear in the ceremony options. */
  readonly challenge: string;
  readonly purpose: EndUserPasskeyChallengePurpose;
  /**
   * The account a `registration` or `reverification` challenge was minted for.
   *
   * Null for `authentication`, which is issued before anybody has said who they are.
   */
  readonly endUserId: string | null;
  readonly expiresAt: Date;
}

/**
 * Issues a ceremony challenge at the scoped endpoint.
 *
 * @param scope - The endpoint the ceremony happens at.
 * @param input - The value, its purpose, its account and its expiry.
 * @returns The stored row.
 */
export async function createEndUserPasskeyChallenge(
  scope: BoundEndpointScope,
  input: EndUserPasskeyChallengeInput,
): Promise<EndUserPasskeyChallenge> {
  const inserted = await executorFor(scope)
    .insert(endUserPasskeyChallenges)
    .values({ ...input, endpointId: scope.endpointId })
    .returning();
  return requireRow(inserted, "insert into end_user_passkey_challenges");
}

/**
 * Spends a ceremony challenge, exactly once, at the endpoint that minted it.
 *
 * One `DELETE … RETURNING` carrying every condition - the value, the endpoint, the
 * purpose and an expiry that has not passed - so a replayed, expired, misdirected or
 * wrongly-purposed challenge is the same answer: nothing. Whether the account it was
 * bound to is the caller is the caller's comparison to make on the row returned.
 *
 * @param scope - The endpoint the ceremony is being completed at.
 * @param challenge - The value the browser signed over.
 * @param purpose - The ceremony it must have been minted for.
 * @param now - The instant to compare the expiry against. Defaults to the
 *   database's own clock.
 * @returns The consumed row, or nothing.
 */
export async function consumeEndUserPasskeyChallenge(
  scope: BoundEndpointScope,
  challenge: string,
  purpose: EndUserPasskeyChallengePurpose,
  now?: Date,
): Promise<EndUserPasskeyChallenge | undefined> {
  const consumed = await executorFor(scope)
    .delete(endUserPasskeyChallenges)
    .where(
      and(
        eq(endUserPasskeyChallenges.challenge, challenge),
        eq(endUserPasskeyChallenges.endpointId, scope.endpointId),
        eq(endUserPasskeyChallenges.purpose, purpose),
        gt(endUserPasskeyChallenges.expiresAt, nowValue(now)),
      ),
    )
    .returning();
  return firstRow(consumed);
}

/**
 * Deletes end user challenges nobody spent before they expired.
 *
 * Part of the cross-tenant expiry sweep, and reachable only with the owning identity:
 * attempted with the serving role it deletes nothing, because the policies hide every
 * row from a connection that has declared no tenant.
 *
 * @param db - A connection with the owning identity.
 * @param before - The cut-off. Defaults to the database's own clock.
 * @returns How many rows were deleted.
 */
export async function deleteExpiredEndUserPasskeyChallenges(
  db: Executor,
  before?: Date,
): Promise<number> {
  const deleted = await db
    .delete(endUserPasskeyChallenges)
    .where(sql`${endUserPasskeyChallenges.expiresAt} <= ${nowValue(before)}`)
    .returning({ id: endUserPasskeyChallenges.id });
  return deleted.length;
}
