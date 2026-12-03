/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The console's view of an end user's passkeys, against a real database.
 *
 * An administrator may see an account's passkeys and remove one - a lost phone is
 * the case - but never register one on the account's behalf, and a viewer may only
 * look. The removal is recorded with the administrator as its actor, since the person
 * whose passkey it was did not do it.
 *
 * Skipped unless `SIGNET_TEST_DATABASE_URL` names a database that may be migrated.
 *
 * Author: John Grimes
 */

import { afterAll, beforeAll, describe, expect, it } from "bun:test";

import { adminJson, adminRequest, tenantPath } from "../test/adminApi.js";
import {
  manageSignIn,
  newEndUser,
  registerEndUserPasskey,
} from "../test/endUserPasskeys.js";
import { createTestStack, testDatabaseUrl } from "../test/harness.js";

import type { TestStack } from "../test/harness.js";

/** The list, as the console reads it. */
interface PasskeyListBody {
  readonly passkeys: readonly {
    readonly id: string;
    readonly name: string;
    readonly createdAt: string;
    readonly lastUsedAt: string | null;
  }[];
}

describe.skipIf(testDatabaseUrl === undefined)(
  "an end user's passkeys in the admin API",
  () => {
    let stack: TestStack;
    let owner: { readonly cookie: string };

    beforeAll(async () => {
      stack = await createTestStack();
      owner = { cookie: await stack.signIn() };
    });

    afterAll(async () => {
      await stack.close();
    });

    /** An account holding one passkey, and the passkey's identifier. */
    async function userWithPasskey(): Promise<{
      readonly userId: string;
      readonly passkeyId: string;
    }> {
      const user = await newEndUser(stack);
      const cookie = await manageSignIn(stack, user.username);
      const { response } = await registerEndUserPasskey(stack, cookie, {
        name: "Phone",
      });
      const body = (await response.json()) as { passkey: { id: string } };
      return { userId: user.id, passkeyId: body.passkey.id };
    }

    /** The admin API path of an account's passkeys. */
    const passkeysOf = (userId: string, suffix = "") =>
      tenantPath(stack, `/users/${userId}/passkeys${suffix}`);

    it("lists an account's passkeys to a viewer", async () => {
      const { userId, passkeyId } = await userWithPasskey();
      const viewer = { bearer: await stack.mintApiToken("viewer") };

      const body = await adminJson<PasskeyListBody>(
        stack,
        "GET",
        passkeysOf(userId),
        { credential: viewer },
      );

      expect(body.passkeys).toHaveLength(1);
      expect(body.passkeys[0]).toMatchObject({
        id: passkeyId,
        name: "Phone",
        lastUsedAt: null,
      });
      // Nothing about the credential itself leaves the server.
      expect(JSON.stringify(body)).not.toContain("publicKey");
    });

    it("answers 404 for an account the tenant does not have", async () => {
      const response = await adminRequest(
        stack,
        "GET",
        passkeysOf("00000000-0000-4000-8000-000000000000"),
        { credential: owner },
      );
      expect(response.status).toBe(404);
    });

    it("does not let a viewer remove one", async () => {
      const { userId, passkeyId } = await userWithPasskey();
      const viewer = { bearer: await stack.mintApiToken("viewer") };

      const response = await adminRequest(
        stack,
        "DELETE",
        passkeysOf(userId, `/${passkeyId}`),
        { credential: viewer },
      );

      expect(response.status).toBe(403);
      const body = await adminJson<PasskeyListBody>(
        stack,
        "GET",
        passkeysOf(userId),
        { credential: owner },
      );
      expect(body.passkeys).toHaveLength(1);
    });

    it("removes one for an administrator, and records the administrator", async () => {
      const { userId, passkeyId } = await userWithPasskey();

      const response = await adminRequest(
        stack,
        "DELETE",
        passkeysOf(userId, `/${passkeyId}`),
        { credential: owner },
      );

      expect(response.status).toBe(204);
      const listed = await adminJson<PasskeyListBody>(
        stack,
        "GET",
        passkeysOf(userId),
        { credential: owner },
      );
      expect(listed.passkeys).toHaveLength(0);

      const audit = await adminJson<{
        events: {
          actorType: string;
          actorId: string | null;
          targetId: string | null;
          detail: Record<string, unknown>;
        }[];
      }>(
        stack,
        "GET",
        tenantPath(stack, "/audit?action=end-user.passkey-removed"),
        { credential: owner },
      );
      const event = audit.events.find(
        (candidate) => candidate.detail["passkeyId"] === passkeyId,
      );
      expect(event?.actorType).toBe("admin-user");
      expect(event?.actorId).toBe(stack.admin.id);
      expect(event?.targetId).toBe(userId);

      const again = await adminRequest(
        stack,
        "DELETE",
        passkeysOf(userId, `/${passkeyId}`),
        { credential: owner },
      );
      expect(again.status).toBe(404);
    });

    it("does not remove a passkey through another account's path", async () => {
      const holder = await userWithPasskey();
      const other = await userWithPasskey();

      const response = await adminRequest(
        stack,
        "DELETE",
        passkeysOf(other.userId, `/${holder.passkeyId}`),
        { credential: owner },
      );

      expect(response.status).toBe(404);
      const listed = await adminJson<PasskeyListBody>(
        stack,
        "GET",
        passkeysOf(holder.userId),
        { credential: owner },
      );
      expect(listed.passkeys).toHaveLength(1);
    });
  },
);
