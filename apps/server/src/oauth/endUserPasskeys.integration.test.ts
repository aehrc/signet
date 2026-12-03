/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * End users' passkeys and self-service passwords, end to end against a real database.
 *
 * Nothing is mocked. The ceremonies are produced by the software authenticator in
 * `../test/`, signed with a real P-256 key, and verified by the server's real
 * verifier - the properties worth asserting here are almost all properties of that
 * verification and of which rows it is allowed to reach: that a credential of another
 * tenant, or of an account with no access to this endpoint, is refused like a wrong
 * password; that a challenge is spent once, at one endpoint, for one purpose; and
 * that changing a password ends the sessions it should and keeps the one it should.
 *
 * Skipped unless `SIGNET_TEST_DATABASE_URL` names a database that may be migrated.
 *
 * Author: John Grimes
 */

import {
  findEndUserByUsername,
  getTenantEndUser,
  setEndUserDisabled,
  setEndUserPasswordHash,
  withTenantScope,
} from "@signet/db";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";

import { adminJson, adminRequest, tenantPath } from "../test/adminApi.js";
import {
  manageRequest,
  manageSignIn,
  newEndUser,
  registerEndUserPasskey,
  registrationOptionsFor,
  sessionCookieFrom,
  signInOptionsFor,
} from "../test/endUserPasskeys.js";
import {
  interactionState,
  startAuthorization,
  pkcePair,
} from "../test/flows.js";
import {
  createTestStack,
  TEST_PASSWORD,
  TEST_PUBLIC_URL,
  testDatabaseUrl,
} from "../test/harness.js";
import { createVirtualAuthenticator } from "../test/virtualAuthenticator.js";

import type { TestStack } from "../test/harness.js";
import type { VirtualAuthenticator } from "../test/virtualAuthenticator.js";
import type { EndUser } from "@signet/db";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";

/** What every refused passkey sign-in answers, whatever the reason. */
const REFUSED = {
  error: "invalid_request",
  error_description: "Those credentials were not accepted",
};

/** The account page, as the management page reads it. */
interface AccountBody {
  readonly user: { readonly displayName: string; readonly username: string };
  readonly tenant: { readonly name: string };
  readonly canManageCredentials: boolean;
  readonly passkeys: readonly {
    readonly id: string;
    readonly name: string;
    readonly createdAt: string;
    readonly lastUsedAt: string | null;
  }[];
}

/** One audit event, as the admin API lists them. */
interface AuditBody {
  readonly events: readonly {
    readonly actorType: string;
    readonly actorId: string | null;
    readonly targetId: string | null;
    readonly detail: Record<string, unknown>;
  }[];
}

describe.skipIf(testDatabaseUrl === undefined)("end user passkeys", () => {
  let stack: TestStack;
  let owner: { readonly cookie: string };

  beforeAll(async () => {
    stack = await createTestStack();
    owner = { cookie: await stack.signIn() };
  });

  afterAll(async () => {
    await stack.close();
  });

  /** A fresh account with a password, signed in to the management page. */
  async function signedInUser(
    at: TestStack = stack,
  ): Promise<{ readonly user: EndUser; readonly cookie: string }> {
    const user = await newEndUser(at);
    return { user, cookie: await manageSignIn(at, user.username) };
  }

  /** A fresh account holding one passkey, and the authenticator that holds it. */
  async function userWithPasskey(
    options: { readonly counter?: number } = {},
  ): Promise<{
    readonly user: EndUser;
    readonly cookie: string;
    readonly authenticator: VirtualAuthenticator;
  }> {
    const { user, cookie } = await signedInUser();
    const { authenticator, response } = await registerEndUserPasskey(
      stack,
      cookie,
      options,
    );
    expect(response.status).toBe(201);
    return { user, cookie, authenticator };
  }

  /** Reads the account page. */
  async function account(cookie: string, at: TestStack = stack) {
    const response = await manageRequest(at, "GET", "/manage/account", {
      cookie,
    });
    expect(response.status).toBe(200);
    return (await response.json()) as AccountBody;
  }

  /** Signs in to the management page with a passkey. */
  async function passkeySignIn(
    authenticator: VirtualAuthenticator,
    at: TestStack = stack,
    ceremony: Parameters<VirtualAuthenticator["authenticate"]>[1] = {},
  ): Promise<Response> {
    const options = await signInOptionsFor(at);
    return await manageRequest(at, "POST", "/manage/session/passkey", {
      body: await authenticator.authenticate(options, ceremony),
    });
  }

  /** The tenant's audit events of one action. */
  async function auditOf(action: string) {
    return await adminJson<AuditBody>(
      stack,
      "GET",
      tenantPath(stack, `/audit?action=${action}`),
      { credential: owner },
    );
  }

  /** Whether a management session cookie still admits its holder. */
  async function sessionIsLive(cookie: string, at: TestStack = stack) {
    const response = await manageRequest(at, "GET", "/manage/account", {
      cookie,
    });
    return response.status === 200;
  }

  describe("the account page", () => {
    it("refuses without a session", async () => {
      const response = await manageRequest(stack, "GET", "/manage/account");
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ error: "unauthenticated" });
    });

    it("describes the account, its tenant and its passkeys", async () => {
      const { user, cookie } = await userWithPasskey();

      const body = await account(cookie);

      expect(body.user).toEqual({
        displayName: user.displayName,
        username: user.username,
      });
      expect(body.tenant.name).toBe(stack.tenant.name);
      expect(body.canManageCredentials).toBe(true);
      expect(body.passkeys).toHaveLength(1);
      expect(body.passkeys[0]?.name).toBe("Passkey 1");
    });

    it("says a persona cannot manage credentials, and refuses it", async () => {
      const cookie = await sessionCookieFrom(
        await manageRequest(stack, "POST", "/manage/session", {
          body: { personaId: stack.persona.id },
        }),
      );

      expect((await account(cookie)).canManageCredentials).toBe(false);
      const options = await manageRequest(
        stack,
        "POST",
        "/manage/passkeys/options",
        { cookie, body: { password: "anything at all" } },
      );
      expect(options.status).toBe(400);
      const change = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: { password: "a new password", currentPassword: "anything" },
      });
      expect(change.status).toBe(400);
    });

    it("says an account without a password cannot manage credentials", async () => {
      // Reachable only by a passkey registered before the password was cleared.
      const { user, authenticator } = await userWithPasskey();
      await withTenantScope(stack.context.db, stack.tenantScope, (bound) =>
        setEndUserPasswordHash(bound, user.id, null),
      );
      const cookie = await sessionCookieFrom(
        await passkeySignIn(authenticator),
      );

      expect((await account(cookie)).canManageCredentials).toBe(false);
      const options = await manageRequest(
        stack,
        "POST",
        "/manage/password/passkey-options",
        { cookie },
      );
      expect(options.status).toBe(400);
    });
  });

  describe("registering a passkey", () => {
    it("labels the credential with the username and the tenant", async () => {
      const { user, cookie } = await signedInUser();

      const options = await registrationOptionsFor(stack, cookie);

      expect(options.user.name).toBe(`${user.username} (${stack.tenant.name})`);
      expect(options.user.displayName).toBe(user.displayName);
      expect(options.rp.id).toBe(new URL(TEST_PUBLIC_URL).hostname);
      expect(options.authenticatorSelection?.residentKey).toBe("required");
      expect(options.authenticatorSelection?.userVerification).toBe("required");
    });

    it("excludes the passkeys the account already holds", async () => {
      const { cookie, authenticator } = await userWithPasskey();

      const options = await registrationOptionsFor(stack, cookie);

      expect(options.excludeCredentials?.map((entry) => entry.id)).toEqual([
        authenticator.credentialId,
      ]);
    });

    it("refuses options for a wrong password, and says so", async () => {
      const { cookie } = await signedInUser();

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/passkeys/options",
        { cookie, body: { password: "not the password" } },
      );

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passwordRejected: true });
    });

    it("refuses options without a session", async () => {
      const response = await manageRequest(
        stack,
        "POST",
        "/manage/passkeys/options",
        { body: { password: TEST_PASSWORD } },
      );
      expect(response.status).toBe(401);
    });

    it("stores the passkey and records it in the audit trail", async () => {
      const { user, cookie } = await signedInUser();

      const { response } = await registerEndUserPasskey(stack, cookie, {
        name: "  Laptop  ",
      });

      expect(response.status).toBe(201);
      const body = (await response.json()) as {
        passkey: { id: string; name: string };
      };
      expect(body.passkey.name).toBe("Laptop");
      const event = (await auditOf("end-user.passkey-registered")).events.find(
        (candidate) => candidate.targetId === user.id,
      );
      expect(event?.actorType).toBe("end-user");
      expect(event?.actorId).toBe(user.id);
      expect(event?.detail["passkeyId"]).toBe(body.passkey.id);
    });

    it("refuses an eleventh passkey", async () => {
      const { cookie } = await signedInUser();
      for (let index = 0; index < 10; index += 1) {
        const { response } = await registerEndUserPasskey(stack, cookie);
        expect(response.status).toBe(201);
      }

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/passkeys/options",
        { cookie, body: { password: TEST_PASSWORD } },
      );

      expect(response.status).toBe(409);
      expect(await response.json()).toMatchObject({ error: "conflict" });
    });

    it("refuses a ceremony over a challenge minted for another account", async () => {
      const mine = await signedInUser();
      const theirs = await signedInUser();
      const creation = await registrationOptionsFor(stack, theirs.cookie);
      const authenticator = await createVirtualAuthenticator({
        origin: TEST_PUBLIC_URL,
      });

      const response = await manageRequest(stack, "POST", "/manage/passkeys", {
        cookie: mine.cookie,
        body: { response: await authenticator.register(creation) },
      });

      expect(response.status).toBe(400);
      expect((await account(mine.cookie)).passkeys).toHaveLength(0);
    });

    it("refuses a replayed registration", async () => {
      const { cookie } = await signedInUser();
      const creation = await registrationOptionsFor(stack, cookie);
      const authenticator = await createVirtualAuthenticator({
        origin: TEST_PUBLIC_URL,
      });
      const attestation = await authenticator.register(creation);
      const post = () =>
        manageRequest(stack, "POST", "/manage/passkeys", {
          cookie,
          body: { response: attestation },
        });

      expect((await post()).status).toBe(201);
      expect((await post()).status).toBe(400);
    });

    it("refuses a ceremony performed on another origin", async () => {
      const { cookie } = await signedInUser();
      const creation = await registrationOptionsFor(stack, cookie);
      const authenticator = await createVirtualAuthenticator({
        origin: "https://phishing.example",
      });

      const response = await manageRequest(stack, "POST", "/manage/passkeys", {
        cookie,
        body: { response: await authenticator.register(creation) },
      });

      expect(response.status).toBe(400);
    });
  });

  describe("removing a passkey", () => {
    it("refuses a wrong password, and says so", async () => {
      const { cookie } = await userWithPasskey();
      const [passkey] = (await account(cookie)).passkeys;

      const response = await manageRequest(
        stack,
        "DELETE",
        `/manage/passkeys/${passkey?.id ?? ""}`,
        { cookie, body: { password: "not the password" } },
      );

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passwordRejected: true });
      expect((await account(cookie)).passkeys).toHaveLength(1);
    });

    it("does not find another account's passkey", async () => {
      const theirs = await userWithPasskey();
      const [passkey] = (await account(theirs.cookie)).passkeys;
      const mine = await signedInUser();

      const response = await manageRequest(
        stack,
        "DELETE",
        `/manage/passkeys/${passkey?.id ?? ""}`,
        { cookie: mine.cookie, body: { password: TEST_PASSWORD } },
      );

      expect(response.status).toBe(404);
      expect((await account(theirs.cookie)).passkeys).toHaveLength(1);
    });

    it("removes the caller's own, and records who did it", async () => {
      const { user, cookie, authenticator } = await userWithPasskey();
      const [passkey] = (await account(cookie)).passkeys;

      const response = await manageRequest(
        stack,
        "DELETE",
        `/manage/passkeys/${passkey?.id ?? ""}`,
        { cookie, body: { password: TEST_PASSWORD } },
      );

      expect(response.status).toBe(204);
      expect((await account(cookie)).passkeys).toHaveLength(0);
      const event = (await auditOf("end-user.passkey-removed")).events.find(
        (candidate) => candidate.detail["passkeyId"] === passkey?.id,
      );
      expect(event?.actorType).toBe("end-user");
      expect(event?.actorId).toBe(user.id);
      // And the credential no longer signs anybody in.
      expect((await passkeySignIn(authenticator)).status).toBe(401);
    });
  });

  describe("signing in to the management page", () => {
    it("offers a discoverable ceremony on the deployment's relying party", async () => {
      const options = await signInOptionsFor(stack);

      expect(options.rpId).toBe(new URL(TEST_PUBLIC_URL).hostname);
      expect(options.allowCredentials ?? []).toEqual([]);
      expect(options.userVerification).toBe("required");
    });

    it("opens a session, and records the sign-in as a passkey one", async () => {
      const { user, authenticator } = await userWithPasskey();

      const response = await passkeySignIn(authenticator);

      expect(response.status).toBe(200);
      expect(await response.clone().json()).toMatchObject({
        user: { username: user.username, displayName: user.displayName },
      });
      const cookie = await sessionCookieFrom(response);
      expect(await sessionIsLive(cookie)).toBe(true);
      const event = (await auditOf("end-user.login")).events.find(
        (candidate) =>
          candidate.actorId === user.id &&
          candidate.detail["method"] === "passkey",
      );
      expect(event).toBeDefined();
      // Last use is stamped, so the list can tell somebody which one they use.
      expect((await account(cookie)).passkeys[0]?.lastUsedAt).not.toBeNull();
    });

    it("refuses a replayed assertion", async () => {
      const { authenticator } = await userWithPasskey();
      const options = await signInOptionsFor(stack);
      const assertion = await authenticator.authenticate(options);
      const post = () =>
        manageRequest(stack, "POST", "/manage/session/passkey", {
          body: assertion,
        });

      expect((await post()).status).toBe(200);
      const replayed = await post();
      expect(replayed.status).toBe(401);
      expect(await replayed.json()).toEqual(REFUSED);
    });

    it("refuses a disabled account with the same sentence", async () => {
      const { user, authenticator } = await userWithPasskey();
      await withTenantScope(stack.context.db, stack.tenantScope, (bound) =>
        setEndUserDisabled(bound, user.id, true),
      );

      const response = await passkeySignIn(authenticator);

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual(REFUSED);
      const event = (await auditOf("end-user.login-failed")).events.find(
        (candidate) =>
          candidate.actorId === user.id &&
          candidate.detail["reason"] === "account-disabled",
      );
      expect(event?.detail["method"]).toBe("passkey");
    });

    it("refuses an authenticator that did not verify its user", async () => {
      const { authenticator } = await userWithPasskey();

      const response = await passkeySignIn(authenticator, stack, {
        userVerified: false,
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual(REFUSED);
    });

    it("refuses a counter that went backwards", async () => {
      const { authenticator } = await userWithPasskey({ counter: 5 });

      const response = await passkeySignIn(authenticator, stack, {
        counter: 3,
      });

      expect(response.status).toBe(401);
    });

    it("refuses a credential whose account has no access to this endpoint", async () => {
      const other = await stack.addEndpoint({ slug: `pk-other-${Date.now()}` });
      const { authenticator } = await userWithPasskey();

      const response = await passkeySignIn(authenticator, other);

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual(REFUSED);
    });

    it("signs in at another endpoint the account has been given access to", async () => {
      // The passkey belongs to the account, as the password does.
      const other = await stack.addEndpoint({ slug: `pk-also-${Date.now()}` });
      const { user, authenticator } = await userWithPasskey();
      await adminJson(
        stack,
        "PUT",
        tenantPath(stack, `/endpoints/${other.endpoint.slug}/users/${user.id}`),
        { credential: owner, body: {} },
      );

      expect((await passkeySignIn(authenticator, other)).status).toBe(200);
    });

    it("refuses a credential registered in another tenant", async () => {
      const elsewhere = await createTestStack();
      try {
        const { authenticator } = await userWithPasskey();

        const response = await passkeySignIn(authenticator, elsewhere);

        expect(response.status).toBe(401);
        expect(await response.json()).toEqual(REFUSED);
      } finally {
        await elsewhere.close();
      }
    });

    it("refuses an assertion over a challenge minted for something else", async () => {
      const { cookie, authenticator } = await userWithPasskey();
      const reverification = (await (
        await manageRequest(stack, "POST", "/manage/password/passkey-options", {
          cookie,
        })
      ).json()) as PublicKeyCredentialRequestOptionsJSON;

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/session/passkey",
        { body: await authenticator.authenticate(reverification) },
      );

      expect(response.status).toBe(401);
    });

    it("refuses an assertion over a challenge minted at another endpoint", async () => {
      const other = await stack.addEndpoint({ slug: `pk-mint-${Date.now()}` });
      const { authenticator } = await userWithPasskey();
      const options = await signInOptionsFor(other);

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/session/passkey",
        { body: await authenticator.authenticate(options) },
      );

      expect(response.status).toBe(401);
    });

    it("refuses a challenge whose window has closed", async () => {
      const { authenticator } = await userWithPasskey();
      const options = await signInOptionsFor(stack);
      const assertion = await authenticator.authenticate(options);
      stack.setNow(new Date(Date.now() + 10 * 60 * 1000));
      try {
        const response = await manageRequest(
          stack,
          "POST",
          "/manage/session/passkey",
          { body: assertion },
        );
        expect(response.status).toBe(401);
      } finally {
        stack.setNow(new Date());
      }
    });

    it("refuses every passkey route at an endpoint that federates sign-in", async () => {
      const federating = await stack.addEndpoint({
        slug: `pk-oidc-${Date.now()}`,
        endpoint: { authMode: "oidc" },
      });
      const { authenticator } = await userWithPasskey();

      expect(
        (await manageRequest(federating, "POST", "/passkey/options")).status,
      ).toBe(400);
      const options = await signInOptionsFor(stack);
      const response = await manageRequest(
        federating,
        "POST",
        "/manage/session/passkey",
        { body: await authenticator.authenticate(options) },
      );
      expect(response.status).toBe(400);
    });
  });

  describe("signing in during an authorization", () => {
    /** Starts an authorization on the stack's public client. */
    async function startedAuthorization(at: TestStack = stack) {
      const { challenge } = await pkcePair();
      return await startAuthorization(at, {
        clientId: at.publicClient.clientId,
        scope: "openid patient/Observation.rs",
        challenge,
      });
    }

    it("attaches the account and moves the interaction past sign-in", async () => {
      const { user, authenticator } = await userWithPasskey();
      const sessionId = await startedAuthorization();
      const options = await signInOptionsFor(stack);

      const response = await manageRequest(
        stack,
        "POST",
        `/interaction/${sessionId}/passkey`,
        { body: await authenticator.authenticate(options) },
      );

      expect(response.status).toBe(200);
      expect((await interactionState(stack, sessionId)).step).not.toBe("login");
      const event = (await auditOf("end-user.login")).events.find(
        (candidate) =>
          candidate.actorId === user.id &&
          candidate.detail["method"] === "passkey" &&
          candidate.targetId === sessionId,
      );
      expect(event).toBeDefined();
    });

    it("refuses a credential like a wrong password, and stays at sign-in", async () => {
      const { authenticator } = await userWithPasskey();
      const sessionId = await startedAuthorization();
      const options = await signInOptionsFor(stack);

      const response = await manageRequest(
        stack,
        "POST",
        `/interaction/${sessionId}/passkey`,
        {
          body: await authenticator.authenticate(options, {
            userVerified: false,
          }),
        },
      );

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual(REFUSED);
      expect((await interactionState(stack, sessionId)).step).toBe("login");
    });

    it("refuses at an endpoint that does not check local passwords", async () => {
      const personas = await stack.addEndpoint({
        slug: `pk-personas-${Date.now()}`,
        endpoint: { authMode: "persona" },
      });
      const sessionId = await startedAuthorization(personas);

      const response = await manageRequest(
        personas,
        "POST",
        `/interaction/${sessionId}/passkey`,
        { body: { id: "anything" } },
      );

      expect(response.status).toBe(400);
    });
  });

  describe("recovering a forgotten password", () => {
    /** An assertion from a fresh sign-in challenge. */
    async function assertionFrom(authenticator: VirtualAuthenticator) {
      return await authenticator.authenticate(await signInOptionsFor(stack));
    }

    it("refuses a password that is too short without spending the challenge", async () => {
      const { user, authenticator } = await userWithPasskey();
      const assertion = await assertionFrom(authenticator);

      const short = await manageRequest(
        stack,
        "POST",
        "/manage/password-recovery",
        { body: { password: "short", assertion } },
      );
      expect(short.status).toBe(400);

      const recovered = await manageRequest(
        stack,
        "POST",
        "/manage/password-recovery",
        { body: { password: "a long enough password", assertion } },
      );
      expect(recovered.status).toBe(200);
      expect(await recovered.json()).toMatchObject({
        user: { username: user.username },
      });
    });

    it("sets the password, ends every session and opens a new one", async () => {
      const { user, cookie, authenticator } = await userWithPasskey();
      const other = await stack.addEndpoint({ slug: `pk-rec-${Date.now()}` });
      await adminJson(
        stack,
        "PUT",
        tenantPath(stack, `/endpoints/${other.endpoint.slug}/users/${user.id}`),
        { credential: owner, body: {} },
      );
      const elsewhere = await manageSignIn(other, user.username);

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/password-recovery",
        {
          body: {
            password: "a recovered password",
            assertion: await assertionFrom(authenticator),
          },
        },
      );

      expect(response.status).toBe(200);
      const fresh = await sessionCookieFrom(response);
      expect(await sessionIsLive(fresh)).toBe(true);
      expect(await sessionIsLive(cookie)).toBe(false);
      expect(await sessionIsLive(elsewhere, other)).toBe(false);
      // The new password works and the old one does not.
      expect(
        (
          await manageRequest(stack, "POST", "/manage/session", {
            body: { username: user.username, password: TEST_PASSWORD },
          })
        ).status,
      ).toBe(401);
      await manageSignIn(stack, user.username, "a recovered password");
      const event = (await auditOf("end-user.password-recovered")).events.find(
        (candidate) => candidate.actorId === user.id,
      );
      expect(event).toBeDefined();
      expect(JSON.stringify(event)).not.toContain("a recovered password");
    });

    it("refuses an assertion that does not verify", async () => {
      const { user, authenticator } = await userWithPasskey();

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/password-recovery",
        {
          body: {
            password: "a recovered password",
            assertion: await authenticator.authenticate(
              await signInOptionsFor(stack),
              { userVerified: false },
            ),
          },
        },
      );

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual(REFUSED);
      // Nothing changed: the old password still signs in.
      await manageSignIn(stack, user.username);
    });

    it("refuses at an endpoint that does not check local passwords", async () => {
      const federating = await stack.addEndpoint({
        slug: `pk-rec-oidc-${Date.now()}`,
        endpoint: { authMode: "oidc" },
      });

      const response = await manageRequest(
        federating,
        "POST",
        "/manage/password-recovery",
        { body: { password: "a recovered password", assertion: {} } },
      );

      expect(response.status).toBe(400);
    });
  });

  describe("changing the password while signed in", () => {
    it("keeps the caller's session and ends the others, at every endpoint", async () => {
      const { user, cookie } = await signedInUser();
      const sibling = await manageSignIn(stack, user.username);
      const other = await stack.addEndpoint({ slug: `pk-chg-${Date.now()}` });
      await adminJson(
        stack,
        "PUT",
        tenantPath(stack, `/endpoints/${other.endpoint.slug}/users/${user.id}`),
        { credential: owner, body: {} },
      );
      const elsewhere = await manageSignIn(other, user.username);

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: {
          password: "a changed password",
          currentPassword: TEST_PASSWORD,
        },
      });

      expect(response.status).toBe(204);
      expect(await sessionIsLive(cookie)).toBe(true);
      expect(await sessionIsLive(sibling)).toBe(false);
      expect(await sessionIsLive(elsewhere, other)).toBe(false);
      await manageSignIn(stack, user.username, "a changed password");
      const event = (await auditOf("end-user.password-changed")).events.find(
        (candidate) => candidate.actorId === user.id,
      );
      expect(event?.detail["method"]).toBe("password");
      expect(JSON.stringify(event)).not.toContain("a changed password");
    });

    it("refuses a wrong current password, and says so", async () => {
      const { user, cookie } = await signedInUser();

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: { password: "a changed password", currentPassword: "wrong" },
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passwordRejected: true });
      await manageSignIn(stack, user.username);
    });

    it("refuses a change carrying both proofs", async () => {
      const { cookie } = await signedInUser();

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: {
          password: "a changed password",
          currentPassword: TEST_PASSWORD,
          assertion: { id: "x" },
        },
      });

      expect(response.status).toBe(400);
    });

    it("refuses without a session", async () => {
      const response = await manageRequest(stack, "POST", "/manage/password", {
        body: {
          password: "a changed password",
          currentPassword: TEST_PASSWORD,
        },
      });
      expect(response.status).toBe(401);
    });

    it("offers no passkey ceremony to an account with no passkeys", async () => {
      const { cookie } = await signedInUser();

      const response = await manageRequest(
        stack,
        "POST",
        "/manage/password/passkey-options",
        { cookie },
      );

      expect(response.status).toBe(400);
    });

    it("accepts one of the caller's passkeys in place of the current password", async () => {
      const { user, cookie, authenticator } = await userWithPasskey();
      const optionsResponse = await manageRequest(
        stack,
        "POST",
        "/manage/password/passkey-options",
        { cookie },
      );
      expect(optionsResponse.status).toBe(200);
      const options =
        (await optionsResponse.json()) as PublicKeyCredentialRequestOptionsJSON;
      expect(options.allowCredentials?.map((entry) => entry.id)).toEqual([
        authenticator.credentialId,
      ]);

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: {
          password: "a changed password",
          assertion: await authenticator.authenticate(options),
        },
      });

      expect(response.status).toBe(204);
      await manageSignIn(stack, user.username, "a changed password");
      const event = (await auditOf("end-user.password-changed")).events.find(
        (candidate) => candidate.actorId === user.id,
      );
      expect(event?.detail["method"]).toBe("passkey");
    });

    it("refuses a reverification challenge minted for another account", async () => {
      const mine = await userWithPasskey();
      const theirs = await userWithPasskey();
      const theirOptions = (await (
        await manageRequest(stack, "POST", "/manage/password/passkey-options", {
          cookie: theirs.cookie,
        })
      ).json()) as PublicKeyCredentialRequestOptionsJSON;

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie: mine.cookie,
        body: {
          password: "a changed password",
          assertion: await mine.authenticator.authenticate(theirOptions),
        },
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passkeyRejected: true });
      await manageSignIn(stack, mine.user.username);
    });

    it("refuses another account's passkey", async () => {
      const mine = await userWithPasskey();
      const theirs = await userWithPasskey();
      const myOptions = (await (
        await manageRequest(stack, "POST", "/manage/password/passkey-options", {
          cookie: mine.cookie,
        })
      ).json()) as PublicKeyCredentialRequestOptionsJSON;

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie: mine.cookie,
        body: {
          password: "a changed password",
          assertion: await theirs.authenticator.authenticate(myOptions),
        },
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passkeyRejected: true });
    });

    it("refuses an assertion over a sign-in challenge", async () => {
      const { cookie, authenticator } = await userWithPasskey();

      const response = await manageRequest(stack, "POST", "/manage/password", {
        cookie,
        body: {
          password: "a changed password",
          assertion: await authenticator.authenticate(
            await signInOptionsFor(stack),
          ),
        },
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ passkeyRejected: true });
    });

    it("refuses at an endpoint that does not check local passwords", async () => {
      const personas = await stack.addEndpoint({
        slug: `pk-chg-personas-${Date.now()}`,
        endpoint: { authMode: "persona" },
      });
      const user = await newEndUser(personas);
      // A persona-mode endpoint still admits a password at the management page; it
      // has no passwords of its own to manage.
      const cookie = await manageSignIn(personas, user.username);

      expect((await account(cookie, personas)).canManageCredentials).toBe(
        false,
      );
      const response = await manageRequest(
        personas,
        "POST",
        "/manage/password",
        {
          cookie,
          body: {
            password: "a changed password",
            currentPassword: TEST_PASSWORD,
          },
        },
      );
      expect(response.status).toBe(400);
      const stored = await withTenantScope(
        stack.context.db,
        stack.tenantScope,
        (bound) => getTenantEndUser(bound, user.id),
      );
      expect(stored?.passwordHash).not.toBeNull();
    });
  });

  it("removes an account's passkeys with the account", async () => {
    const { user, authenticator } = await userWithPasskey();
    const deleted = await adminRequest(
      stack,
      "DELETE",
      tenantPath(stack, `/users/${user.id}`),
      { credential: owner },
    );
    expect(deleted.status).toBe(204);

    expect((await passkeySignIn(authenticator)).status).toBe(401);
    expect(
      await withTenantScope(stack.context.db, stack.scope, (bound) =>
        findEndUserByUsername(bound, user.username),
      ),
    ).toBeUndefined();
  });
});
