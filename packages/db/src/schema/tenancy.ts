/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Tenancy and administrative identity.
 *
 * A tenant owns endpoints; an admin user is a person, and may be a member of
 * several tenants. Every credential in this file is stored as a hash - Signet
 * holds no bearer secret it could hand back.
 *
 * Author: John Grimes
 */

import { sql } from "drizzle-orm";
import {
  customType,
  index,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";

import {
  createdAt,
  passkeyChallenge,
  passkeyCredential,
  sessionLifecycle,
  timestamps,
} from "./columns.js";
import { tenantLogoVariantEnum, tenantMemberRoleEnum } from "./enums.js";

import type { LogoMediaType } from "@signet/core";

/** An isolation boundary owning endpoints, clients, policies and audit. */
export const tenants = pgTable(
  "tenants",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /** URL path segment, as in `/t/{slug}/e/{endpoint}`. */
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    ...timestamps(),
  },
  (table) => [uniqueIndex("tenants_slug_unique").on(table.slug)],
);

/**
 * A `bytea` column, read and written as a `Uint8Array`.
 *
 * Drizzle has no built-in builder for the type. The driver already returns a
 * `Buffer`, which is a `Uint8Array`, so the mapping is the identity both ways.
 * Defined here rather than in `./columns.js` because that module imports this one,
 * and a value built at load time cannot cross the cycle.
 */
const bytea = customType<{
  data: Uint8Array<ArrayBuffer>;
  driverData: Uint8Array<ArrayBuffer>;
}>({
  dataType: () => "bytea",
});

/**
 * A logo shown in place of the Signet wordmark on the tenant's end-user pages.
 *
 * A table of its own rather than columns on `tenants`, because the tenant row is
 * read on every OAuth request and the image is read only when somebody asks for it.
 * `updated_at` is the image's version: the URL it is served from carries it, so a
 * browser can cache one indefinitely and still see a replacement straight away.
 */
export const tenantLogos = pgTable(
  "tenant_logos",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    variant: tenantLogoVariantEnum("variant").notNull(),
    /** Decided by `inspectLogo` from the bytes, never taken from the upload. */
    mediaType: text("media_type").$type<LogoMediaType>().notNull(),
    content: bytea("content").notNull(),
    ...timestamps(),
  },
  (table) => [
    primaryKey({
      name: "tenant_logos_pk",
      columns: [table.tenantId, table.variant],
    }),
  ],
);

/** A person who signs in to the Signet console. */
export const adminUsers = pgTable(
  "admin_users",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    email: text("email").notNull(),
    /** Argon2id PHC string. Never a recoverable password. */
    passwordHash: text("password_hash").notNull(),
    /**
     * TOTP shared secret, AES-256-GCM envelope-encrypted under
     * `SIGNET_MASTER_KEY`. Null until the user enrols a second factor.
     */
    totpSecretEncrypted: text("totp_secret_encrypted"),
    displayName: text("display_name").notNull(),
    ...createdAt(),
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    /** Set to lock the account out without destroying its audit trail. */
    disabledAt: timestamp("disabled_at", { withTimezone: true }),
  },
  (table) => [
    // Case-insensitive uniqueness without depending on the citext extension,
    // which a managed Postgres may not permit us to create.
    uniqueIndex("admin_users_email_unique").on(sql`lower(${table.email})`),
  ],
);

/** Grants an admin user a role within a tenant. */
export const tenantMembers = pgTable(
  "tenant_members",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    adminUserId: uuid("admin_user_id")
      .notNull()
      .references(() => adminUsers.id, { onDelete: "cascade" }),
    role: tenantMemberRoleEnum("role").notNull(),
    ...createdAt(),
  },
  (table) => [
    primaryKey({
      name: "tenant_members_pk",
      columns: [table.tenantId, table.adminUserId],
    }),
    // The primary key already indexes tenant_id; this covers the reverse
    // lookup, "which tenants may this user see?", on every console request.
    index("tenant_members_admin_user_id_idx").on(table.adminUserId),
  ],
);

/** A personal access token for scripting against the admin API. */
export const apiTokens = pgTable(
  "api_tokens",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    /**
     * SHA-256 of the presented token. Bearer credentials are stored hashed, so
     * a database disclosure cannot be replayed against the API.
     */
    tokenHash: text("token_hash").notNull(),
    role: tenantMemberRoleEnum("role").notNull(),
    /**
     * Nulled when the issuing admin user is deleted; the identifier survives in
     * the corresponding audit event so attribution is not lost.
     */
    createdBy: uuid("created_by").references(() => adminUsers.id, {
      onDelete: "set null",
    }),
    ...createdAt(),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("api_tokens_token_hash_unique").on(table.tokenHash),
    index("api_tokens_tenant_id_idx").on(table.tenantId),
    index("api_tokens_created_by_idx").on(table.createdBy),
    index("api_tokens_expires_at_idx").on(table.expiresAt),
  ],
);

/** A browser session for the console, keyed by an httpOnly cookie. */
export const adminSessions = pgTable(
  "admin_sessions",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    adminUserId: uuid("admin_user_id")
      .notNull()
      .references(() => adminUsers.id, { onDelete: "cascade" }),
    ...sessionLifecycle(),
  },
  (table) => [
    uniqueIndex("admin_sessions_token_hash_unique").on(table.tokenHash),
    index("admin_sessions_admin_user_id_idx").on(table.adminUserId),
    index("admin_sessions_expires_at_idx").on(table.expiresAt),
  ],
);

/**
 * A WebAuthn passkey registered against a console identity.
 *
 * Belongs to the person, like the identity itself: one human may administer several
 * tenants and carries one set of authenticators across all of them. An account holds
 * up to ten, and none of the columns here is a secret - see `passkeyCredential` in
 * `./columns.ts`.
 */
export const adminPasskeys = pgTable(
  "admin_passkeys",
  {
    ...passkeyCredential(),
    adminUserId: uuid("admin_user_id")
      .notNull()
      .references(() => adminUsers.id, { onDelete: "cascade" }),
  },
  (table) => [
    uniqueIndex("admin_passkeys_credential_id_unique").on(table.credentialId),
    index("admin_passkeys_admin_user_id_idx").on(table.adminUserId),
  ],
);

/**
 * An outstanding WebAuthn ceremony challenge.
 *
 * Consumption is one `DELETE … RETURNING`, so two callers presenting the same
 * challenge cannot both win it. The purpose is `registration` or `authentication`.
 */
export const adminPasskeyChallenges = pgTable(
  "admin_passkey_challenges",
  {
    ...passkeyChallenge(),
    /**
     * The identity a registration challenge was minted for.
     *
     * Null for an authentication challenge, which is issued before anybody has
     * identified themselves - that is the point of a discoverable credential. A
     * registration challenge is bound to the account whose password minted it, and
     * the verify step compares the two.
     */
    adminUserId: uuid("admin_user_id").references(() => adminUsers.id, {
      onDelete: "cascade",
    }),
  },
  (table) => [
    uniqueIndex("admin_passkey_challenges_challenge_unique").on(
      table.challenge,
    ),
    index("admin_passkey_challenges_admin_user_id_idx").on(table.adminUserId),
    index("admin_passkey_challenges_expires_at_idx").on(table.expiresAt),
  ],
);

/** A tenant row as selected. */
export type Tenant = typeof tenants.$inferSelect;
/** Values required to insert a tenant. */
export type NewTenant = typeof tenants.$inferInsert;

/** A tenant logo row as selected. */
export type TenantLogo = typeof tenantLogos.$inferSelect;
/** Values required to insert a tenant logo. */
export type NewTenantLogo = typeof tenantLogos.$inferInsert;

/** An admin user row as selected. */
export type AdminUser = typeof adminUsers.$inferSelect;
/** Values required to insert an admin user. */
export type NewAdminUser = typeof adminUsers.$inferInsert;

/** A tenant membership row as selected. */
export type TenantMember = typeof tenantMembers.$inferSelect;
/** Values required to insert a tenant membership. */
export type NewTenantMember = typeof tenantMembers.$inferInsert;

/** An API token row as selected. */
export type ApiToken = typeof apiTokens.$inferSelect;
/** Values required to insert an API token. */
export type NewApiToken = typeof apiTokens.$inferInsert;

/** An admin session row as selected. */
export type AdminSession = typeof adminSessions.$inferSelect;
/** Values required to insert an admin session. */
export type NewAdminSession = typeof adminSessions.$inferInsert;

/** A registered passkey as selected. */
export type AdminPasskey = typeof adminPasskeys.$inferSelect;
/** Values required to insert a passkey. */
export type NewAdminPasskey = typeof adminPasskeys.$inferInsert;

/** An outstanding ceremony challenge as selected. */
export type AdminPasskeyChallenge = typeof adminPasskeyChallenges.$inferSelect;
/** Values required to insert a ceremony challenge. */
export type NewAdminPasskeyChallenge =
  typeof adminPasskeyChallenges.$inferInsert;
