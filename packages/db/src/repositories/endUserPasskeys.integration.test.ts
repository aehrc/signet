/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * End users' passkeys and their ceremony challenges, against Postgres.
 *
 * Every call is made as the serving role, so what these tests observe is what the
 * isolation policies permit rather than what the owner is exempt from. The properties
 * worth asserting are the ones a check in application code could not give: the cap
 * holding under a row lock, a duplicate leaving the enclosing transaction usable, a
 * challenge spent exactly once at exactly one endpoint, and a credential resolving
 * only to an account of this tenant with access to this endpoint.
 *
 * Skipped unless `SIGNET_TEST_DATABASE_URL` names a throwaway database.
 *
 * Author: John Grimes
 */

import { MAX_PASSKEYS_PER_ACCOUNT } from "@signet/core";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "bun:test";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import { fileURLToPath } from "node:url";
import postgres from "postgres";

import { withTenantScope } from "../rls.js";
import { createEndpoint } from "./endpoints.js";
import {
  consumeEndUserPasskeyChallenge,
  createEndUserPasskeyChallenge,
  deleteExpiredEndUserPasskeyChallenges,
  findEndUserPasskeyAtEndpoint,
  insertEndUserPasskey,
  listEndUserPasskeys,
  recordEndUserPasskeyUse,
  removeEndUserPasskey,
} from "./endUserPasskeys.js";
import {
  createEndUser,
  deleteEndUser,
  grantEndpointAccess,
  setEndUserDisabled,
} from "./endUsers.js";
import {
  createEndUserSession,
  findLiveEndUserSession,
  revokeEndUserSessionsFor,
} from "./endUserSessions.js";
import { endpointScopeFromRow, tenantScopeFromRow } from "./scope.js";
import { sweepExpiredRuntimeRows } from "./sweep.js";
import { createTenant } from "./tenants.js";
import { tenants } from "../schema/tenancy.js";
import { isTestSchemaReady } from "../test/schemaReady.js";
import { prepareServingRole, servingRoleUrl } from "../test/servingRole.js";

import type {
  EndUserPasskeyInput,
  EndUserPasskeyInsert,
} from "./endUserPasskeys.js";
import type { Executor } from "./executor.js";
import type { EndpointScope, TenantScope } from "./scope.js";

const databaseUrl = process.env.SIGNET_TEST_DATABASE_URL;

const describeWithDatabase =
  databaseUrl === undefined ? describe.skip : describe;

const migrationsFolder = fileURLToPath(
  new URL("../../drizzle", import.meta.url),
);

/** The same lock every suite that may have to migrate takes. */
const MIGRATION_LOCK_KEY = 5_348_464;

/** A tenant with two endpoints, so access to one can be told from access to both. */
interface Fixture {
  readonly tenantScope: TenantScope;
  readonly endpointScope: EndpointScope;
  readonly otherEndpointScope: EndpointScope;
}

describeWithDatabase("end user passkeys against Postgres", () => {
  let ownerSql: ReturnType<typeof postgres> | undefined;
  let servingSql: ReturnType<typeof postgres> | undefined;
  let owner: Executor;
  let db: Executor;
  const createdTenantIds: string[] = [];
  let sequence = 0;

  beforeAll(async () => {
    ownerSql = postgres(databaseUrl ?? "", { max: 2, onnotice: () => {} });
    owner = drizzle(ownerSql);
    if (!isTestSchemaReady()) {
      await ownerSql`select pg_advisory_lock(${MIGRATION_LOCK_KEY})`;
      try {
        await migrate(drizzle(ownerSql), { migrationsFolder });
        await prepareServingRole(owner);
      } finally {
        await ownerSql`select pg_advisory_unlock(${MIGRATION_LOCK_KEY})`;
      }
    }
    servingSql = postgres(servingRoleUrl(databaseUrl ?? ""), {
      max: 3,
      onnotice: () => {},
    });
    db = drizzle(servingSql);
  });

  afterEach(async () => {
    while (createdTenantIds.length > 0) {
      const id = createdTenantIds.pop();
      if (id !== undefined) {
        await owner.delete(tenants).where(eq(tenants.id, id));
      }
    }
  });

  afterAll(async () => {
    await servingSql?.end();
    await ownerSql?.end();
  });

  /** A distinct suffix, so slugs and identifiers never collide across tests. */
  function unique(): string {
    sequence += 1;
    return `${Date.now().toString(36)}-${sequence}`;
  }

  /** Creates a tenant with two endpoints, registered for deletion after the test. */
  async function newFixture(): Promise<Fixture> {
    const tenant = await createTenant(db, {
      slug: `pk-${unique()}`,
      name: "Passkey test tenant",
    });
    createdTenantIds.push(tenant.id);
    const tenantScope = tenantScopeFromRow(tenant);
    const endpointIn = async () =>
      endpointScopeFromRow(
        tenantScope,
        await withTenantScope(db, tenantScope, (bound) =>
          createEndpoint(bound, {
            slug: `e-${unique()}`,
            name: "Endpoint",
            kind: "smart",
            audience: "https://fhir.example.org/fhir",
          }),
        ),
      );
    return {
      tenantScope,
      endpointScope: await endpointIn(),
      otherEndpointScope: await endpointIn(),
    };
  }

  /** An account with a password and access to the fixture's first endpoint. */
  async function newUser(fixture: Fixture, access = true): Promise<string> {
    return await withTenantScope(db, fixture.endpointScope, async (bound) => {
      const user = await createEndUser(bound, {
        username: `user-${unique()}`,
        displayName: "End user",
        passwordHash: "$argon2id$placeholder",
      });
      if (access) {
        await grantEndpointAccess(bound, user.id);
      }
      return user.id;
    });
  }

  /** Registers a passkey with fields nothing else in the run will collide on. */
  async function register(
    fixture: Fixture,
    endUserId: string,
    overrides: Partial<EndUserPasskeyInput> = {},
  ) {
    return await withTenantScope(db, fixture.tenantScope, (bound) =>
      insertEndUserPasskey(bound, {
        endUserId,
        credentialId: `cred-${unique()}`,
        publicKey: `key-${unique()}`,
        counter: 0,
        transports: ["internal"],
        name: "Test key",
        ...overrides,
      }),
    );
  }

  /** Narrows a registration to its row, failing the test when it was refused. */
  function registered(outcome: EndUserPasskeyInsert): { readonly id: string } {
    if (!outcome.ok) {
      throw new Error(`registration refused: ${outcome.reason}`);
    }
    return outcome.passkey;
  }

  /** Lists an account's passkeys in the fixture's tenant. */
  async function list(fixture: Fixture, endUserId: string) {
    return await withTenantScope(db, fixture.tenantScope, (bound) =>
      listEndUserPasskeys(bound, endUserId),
    );
  }

  describe("registration", () => {
    it("lists an account's own passkeys, oldest first", async () => {
      const fixture = await newFixture();
      const mine = await newUser(fixture);
      const theirs = await newUser(fixture);
      await register(fixture, mine, { name: "First" });
      await register(fixture, mine, { name: "Second" });
      await register(fixture, theirs, { name: "Not mine" });

      expect((await list(fixture, mine)).map((row) => row.name)).toEqual([
        "First",
        "Second",
      ]);
    });

    it("refuses an eleventh passkey on one account", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      for (let index = 0; index < MAX_PASSKEYS_PER_ACCOUNT; index += 1) {
        expect((await register(fixture, user)).ok).toBe(true);
      }

      expect(await register(fixture, user)).toEqual({
        ok: false,
        reason: "cap-reached",
      });
      expect(await list(fixture, user)).toHaveLength(MAX_PASSKEYS_PER_ACCOUNT);
    });

    it("holds the cap when the last two registrations race", async () => {
      // Serialised on the account's row, so two registrations arriving together
      // cannot both count nine.
      const fixture = await newFixture();
      const user = await newUser(fixture);
      for (let index = 0; index < MAX_PASSKEYS_PER_ACCOUNT - 1; index += 1) {
        await register(fixture, user);
      }

      const outcomes = await Promise.all([
        register(fixture, user),
        register(fixture, user),
      ]);

      expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
      expect(await list(fixture, user)).toHaveLength(MAX_PASSKEYS_PER_ACCOUNT);
    });

    it("refuses a credential already registered, leaving the transaction usable", async () => {
      const fixture = await newFixture();
      const first = await newUser(fixture);
      const second = await newUser(fixture);
      const credentialId = `shared-${unique()}`;
      expect((await register(fixture, first, { credentialId })).ok).toBe(true);

      // The duplicate is caught inside a savepoint, so a caller that registers as
      // part of a larger transaction can carry on with it afterwards.
      const afterwards = await withTenantScope(
        db,
        fixture.tenantScope,
        async (bound) => {
          const outcome = await insertEndUserPasskey(bound, {
            endUserId: second,
            credentialId,
            publicKey: "key",
            counter: 0,
            transports: [],
            name: "Duplicate",
          });
          return { outcome, listed: await listEndUserPasskeys(bound, first) };
        },
      );

      expect(afterwards.outcome).toEqual({
        ok: false,
        reason: "already-registered",
      });
      expect(afterwards.listed).toHaveLength(1);
    });

    it("cannot register a passkey for another tenant's account", async () => {
      const fixture = await newFixture();
      const elsewhere = await newFixture();
      const stranger = await newUser(elsewhere);

      // The account's row is invisible from here, so the policy refuses the write
      // rather than letting a row point across tenants.
      expect(register(fixture, stranger)).rejects.toThrow();
      expect(await list(elsewhere, stranger)).toHaveLength(0);
    });

    it("goes when the account does", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      await register(fixture, user);

      await withTenantScope(db, fixture.tenantScope, (bound) =>
        deleteEndUser(bound, user),
      );

      expect(await list(fixture, user)).toHaveLength(0);
    });
  });

  describe("resolution at an endpoint", () => {
    it("resolves a credential to its passkey and the account as this endpoint sees it", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const credentialId = `find-${unique()}`;
      await register(fixture, user, { credentialId, name: "Findable" });

      const found = await withTenantScope(db, fixture.endpointScope, (bound) =>
        findEndUserPasskeyAtEndpoint(bound, credentialId),
      );

      expect(found?.passkey.name).toBe("Findable");
      expect(found?.user.id).toBe(user);
      expect(found?.user).toHaveProperty("fhirUserReference");
    });

    it("answers nothing at an endpoint the account has no access to", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const credentialId = `find-${unique()}`;
      await register(fixture, user, { credentialId });

      expect(
        await withTenantScope(db, fixture.otherEndpointScope, (bound) =>
          findEndUserPasskeyAtEndpoint(bound, credentialId),
        ),
      ).toBeUndefined();
    });

    it("answers nothing for another tenant's credential", async () => {
      const fixture = await newFixture();
      const elsewhere = await newFixture();
      const stranger = await newUser(elsewhere);
      const credentialId = `find-${unique()}`;
      await register(elsewhere, stranger, { credentialId });

      expect(
        await withTenantScope(db, fixture.endpointScope, (bound) =>
          findEndUserPasskeyAtEndpoint(bound, credentialId),
        ),
      ).toBeUndefined();
    });

    it("returns a disabled account, for the policy to refuse by name", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const credentialId = `find-${unique()}`;
      await register(fixture, user, { credentialId });
      await withTenantScope(db, fixture.tenantScope, (bound) =>
        setEndUserDisabled(bound, user, true),
      );

      const found = await withTenantScope(db, fixture.endpointScope, (bound) =>
        findEndUserPasskeyAtEndpoint(bound, credentialId),
      );

      expect(found?.user.disabledAt).not.toBeNull();
    });

    it("answers nothing for a credential nobody registered", async () => {
      const fixture = await newFixture();
      expect(
        await withTenantScope(db, fixture.endpointScope, (bound) =>
          findEndUserPasskeyAtEndpoint(bound, `absent-${unique()}`),
        ),
      ).toBeUndefined();
    });
  });

  describe("use and removal", () => {
    it("advances a counter that moved forward and refuses one that did not", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const passkey = registered(await register(fixture, user, { counter: 4 }));
      const record = (counter: number) =>
        withTenantScope(db, fixture.tenantScope, (bound) =>
          recordEndUserPasskeyUse(bound, passkey.id, counter, new Date()),
        );

      expect(await record(4)).toBe(false);
      expect(await record(5)).toBe(true);

      const [stored] = await list(fixture, user);
      expect(stored?.counter).toBe(5);
      expect(stored?.lastUsedAt).not.toBeNull();
    });

    it("stamps the last use of an authenticator that always reports zero", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const passkey = registered(await register(fixture, user));

      expect(
        await withTenantScope(db, fixture.tenantScope, (bound) =>
          recordEndUserPasskeyUse(bound, passkey.id, 0),
        ),
      ).toBe(true);
      expect((await list(fixture, user))[0]?.lastUsedAt).not.toBeNull();
    });

    it("removes a passkey only for the account that owns it", async () => {
      const fixture = await newFixture();
      const owner_ = await newUser(fixture);
      const stranger = await newUser(fixture);
      const passkey = registered(await register(fixture, owner_));
      const remove = (endUserId: string) =>
        withTenantScope(db, fixture.tenantScope, (bound) =>
          removeEndUserPasskey(bound, endUserId, passkey.id),
        );

      expect(await remove(stranger)).toBe(false);
      expect(await list(fixture, owner_)).toHaveLength(1);
      expect(await remove(owner_)).toBe(true);
      expect(await remove(owner_)).toBe(false);
    });

    it("does not remove another tenant's passkey", async () => {
      const fixture = await newFixture();
      const elsewhere = await newFixture();
      const stranger = await newUser(elsewhere);
      const passkey = registered(await register(elsewhere, stranger));

      expect(
        await withTenantScope(db, fixture.tenantScope, (bound) =>
          removeEndUserPasskey(bound, stranger, passkey.id),
        ),
      ).toBe(false);
      expect(await list(elsewhere, stranger)).toHaveLength(1);
    });
  });

  describe("challenges", () => {
    /** Mints a challenge at an endpoint, a minute from expiry unless told otherwise. */
    async function mint(
      scope: EndpointScope,
      purpose: "registration" | "authentication" | "reverification",
      endUserId: string | null,
      expiresInMs = 60_000,
    ): Promise<string> {
      const challenge = `chal-${unique()}`;
      await withTenantScope(db, scope, (bound) =>
        createEndUserPasskeyChallenge(bound, {
          challenge,
          purpose,
          endUserId,
          expiresAt: new Date(Date.now() + expiresInMs),
        }),
      );
      return challenge;
    }

    /** Tries to spend a challenge at an endpoint. */
    async function consume(
      scope: EndpointScope,
      challenge: string,
      purpose: "registration" | "authentication" | "reverification",
    ) {
      return await withTenantScope(db, scope, (bound) =>
        consumeEndUserPasskeyChallenge(bound, challenge, purpose),
      );
    }

    it("spends a challenge exactly once", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const challenge = await mint(fixture.endpointScope, "registration", user);

      expect(
        (await consume(fixture.endpointScope, challenge, "registration"))
          ?.endUserId,
      ).toBe(user);
      expect(
        await consume(fixture.endpointScope, challenge, "registration"),
      ).toBeUndefined();
    });

    it("refuses a challenge presented for another purpose", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      const challenge = await mint(
        fixture.endpointScope,
        "reverification",
        user,
      );

      expect(
        await consume(fixture.endpointScope, challenge, "authentication"),
      ).toBeUndefined();
      expect(
        await consume(fixture.endpointScope, challenge, "registration"),
      ).toBeUndefined();
      expect(
        await consume(fixture.endpointScope, challenge, "reverification"),
      ).toBeDefined();
    });

    it("refuses a challenge minted at another endpoint", async () => {
      const fixture = await newFixture();
      const challenge = await mint(
        fixture.endpointScope,
        "authentication",
        null,
      );

      expect(
        await consume(fixture.otherEndpointScope, challenge, "authentication"),
      ).toBeUndefined();
      expect(
        await consume(fixture.endpointScope, challenge, "authentication"),
      ).toBeDefined();
    });

    it("refuses a challenge minted in another tenant", async () => {
      const fixture = await newFixture();
      const elsewhere = await newFixture();
      const challenge = await mint(
        elsewhere.endpointScope,
        "authentication",
        null,
      );

      expect(
        await consume(fixture.endpointScope, challenge, "authentication"),
      ).toBeUndefined();
    });

    it("refuses a challenge whose window has closed", async () => {
      const fixture = await newFixture();
      const challenge = await mint(
        fixture.endpointScope,
        "authentication",
        null,
        -1000,
      );

      expect(
        await consume(fixture.endpointScope, challenge, "authentication"),
      ).toBeUndefined();
    });

    it("cannot bind a challenge to another tenant's account", async () => {
      const fixture = await newFixture();
      const elsewhere = await newFixture();
      const stranger = await newUser(elsewhere);

      expect(
        mint(fixture.endpointScope, "registration", stranger),
      ).rejects.toThrow();
    });

    it("sweeps expired challenges, with the owner only", async () => {
      const fixture = await newFixture();
      const stale = await mint(
        fixture.endpointScope,
        "authentication",
        null,
        -1000,
      );
      const live = await mint(fixture.endpointScope, "authentication", null);

      // The serving role has declared no tenant, so the policies hide every row.
      expect(await deleteExpiredEndUserPasskeyChallenges(db)).toBe(0);
      expect(
        (await sweepExpiredRuntimeRows(owner)).endUserPasskeyChallenges,
      ).toBeGreaterThanOrEqual(1);

      expect(
        await consume(fixture.endpointScope, stale, "authentication"),
      ).toBeUndefined();
      expect(
        await consume(fixture.endpointScope, live, "authentication"),
      ).toBeDefined();
    });
  });

  describe("revoking an account's sessions", () => {
    it("keeps the one session it is told to keep, at every endpoint", async () => {
      const fixture = await newFixture();
      const user = await newUser(fixture);
      await withTenantScope(db, fixture.otherEndpointScope, (bound) =>
        grantEndpointAccess(bound, user),
      );
      const open = async (scope: EndpointScope, tokenHash: string) =>
        await withTenantScope(db, scope, (bound) =>
          createEndUserSession(bound, {
            endUserId: user,
            tokenHash,
            expiresAt: new Date(Date.now() + 600_000),
            ip: null,
            userAgent: null,
          }),
        );
      const kept = await open(fixture.endpointScope, `kept-${unique()}`);
      const sibling = `sibling-${unique()}`;
      await open(fixture.endpointScope, sibling);
      const elsewhere = `elsewhere-${unique()}`;
      await open(fixture.otherEndpointScope, elsewhere);

      const revoked = await withTenantScope(db, fixture.tenantScope, (bound) =>
        revokeEndUserSessionsFor(bound, user, undefined, kept.id),
      );

      expect(revoked).toBe(2);
      const live = async (scope: EndpointScope, tokenHash: string) =>
        await withTenantScope(db, scope, (bound) =>
          findLiveEndUserSession(bound, tokenHash),
        );
      expect(await live(fixture.endpointScope, kept.tokenHash)).toBeDefined();
      expect(await live(fixture.endpointScope, sibling)).toBeUndefined();
      expect(await live(fixture.otherEndpointScope, elsewhere)).toBeUndefined();
    });
  });
});
