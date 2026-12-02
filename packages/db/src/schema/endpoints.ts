/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Endpoint configuration: the authorization servers a tenant runs.
 *
 * An endpoint is one SMART issuer in front of one FHIR base URL. Its capability
 * flags are stored as discrete boolean columns rather than a single JSONB blob,
 * deliberately: the set is closed by SMART App Launch 2.2.0, every flag is a
 * conformance claim published in `.well-known/smart-configuration`, and a
 * missing JSONB key would silently read as `false` - quietly withdrawing an
 * advertised capability. Discrete columns make each flag a `NOT NULL DEFAULT`
 * with a visible migration, and let the console filter on them in SQL.
 *
 * Author: John Grimes
 */

import {
  boolean,
  index,
  integer,
  jsonb,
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
  timestamps,
} from "./columns.js";
import {
  endpointAuthModeEnum,
  endpointConsentModeEnum,
  endpointKeyAlgorithmEnum,
  endpointKeyStatusEnum,
  endpointKindEnum,
  endpointStatusEnum,
} from "./enums.js";
import { tenants } from "./tenancy.js";

import type { LaunchContext } from "@signet/core";

/**
 * How an upstream OIDC provider's claims map onto Signet's user model.
 *
 * Each value is the name of a claim in the upstream ID token or userinfo
 * response; each key is the Signet field it populates.
 */
export interface IdpClaimMappings {
  /** Claim yielding a relative FHIR reference, e.g. `Practitioner/123`. */
  readonly fhirUser?: string;
  /** Claim yielding roles, as either an array or a space-delimited string. */
  readonly roles?: string;
  readonly displayName?: string;
  /**
   * Claim yielding the user's email address. The upstream `email_verified`
   * claim is carried across beside it.
   */
  readonly email?: string;
  /** Further claims to copy verbatim into the user's attributes. */
  readonly attributes?: readonly string[];
}

/**
 * An authorization server issuer: SMART on FHIR in front of one FHIR base URL,
 * or plain OAuth 2.0 / OpenID Connect in front of one API.
 */
export const endpoints = pgTable(
  "endpoints",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    /** URL path segment, as in `/t/{tenant}/e/{slug}`. */
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    description: text("description"),
    /** Plain text shown on the end-user sign-in page. */
    loginMessage: text("login_message"),
    /**
     * Fixed at creation, and with no column default: every insert names its
     * kind, so a forgotten value fails rather than quietly becoming SMART.
     */
    kind: endpointKindEnum("kind").notNull(),
    /**
     * The `aud` of every access token this endpoint issues. On a SMART on FHIR
     * endpoint, the FHIR server's base URL.
     */
    audience: text("audience").notNull(),

    // Launch modes.
    supportsEhrLaunch: boolean("supports_ehr_launch").notNull().default(true),
    supportsStandaloneLaunch: boolean("supports_standalone_launch")
      .notNull()
      .default(true),
    supportsAuthorizePost: boolean("supports_authorize_post")
      .notNull()
      .default(false),

    // Client types.
    allowsPublicClients: boolean("allows_public_clients")
      .notNull()
      .default(true),
    allowsConfidentialSymmetricClients: boolean(
      "allows_confidential_symmetric_clients",
    )
      .notNull()
      .default(true),
    allowsConfidentialAsymmetricClients: boolean(
      "allows_confidential_asymmetric_clients",
    )
      .notNull()
      .default(true),

    // Single sign-on.
    supportsOpenIdConnect: boolean("supports_openid_connect")
      .notNull()
      .default(true),

    // UI integration.
    supportsPatientBanner: boolean("supports_patient_banner")
      .notNull()
      .default(true),
    supportsStyling: boolean("supports_styling").notNull().default(false),

    // Launch context.
    supportsEhrPatientContext: boolean("supports_ehr_patient_context")
      .notNull()
      .default(true),
    supportsEhrEncounterContext: boolean("supports_ehr_encounter_context")
      .notNull()
      .default(true),
    supportsStandalonePatientContext: boolean(
      "supports_standalone_patient_context",
    )
      .notNull()
      .default(true),
    supportsStandaloneEncounterContext: boolean(
      "supports_standalone_encounter_context",
    )
      .notNull()
      .default(false),

    // Permissions.
    supportsOfflineAccess: boolean("supports_offline_access")
      .notNull()
      .default(true),
    supportsOnlineAccess: boolean("supports_online_access")
      .notNull()
      .default(true),
    supportsPatientScopes: boolean("supports_patient_scopes")
      .notNull()
      .default(true),
    supportsUserScopes: boolean("supports_user_scopes").notNull().default(true),
    supportsV1Scopes: boolean("supports_v1_scopes").notNull().default(true),
    supportsV2Scopes: boolean("supports_v2_scopes").notNull().default(true),

    /** Enables `client_credentials` for SMART Backend Services. */
    supportsBackendServices: boolean("supports_backend_services")
      .notNull()
      .default(true),
    /** Dynamic registration is off unless an operator turns it on. */
    supportsDynamicRegistration: boolean("supports_dynamic_registration")
      .notNull()
      .default(false),

    /**
     * Advertised in `scopes_supported`. A Postgres array rather than JSONB so
     * that "which endpoints advertise this scope?" is an indexable containment
     * query instead of a JSON traversal.
     */
    scopesSupported: text("scopes_supported").array().notNull().default([]),

    /** User Access Brand bundle URL, published in discovery when set. */
    userAccessBrandBundle: text("user_access_brand_bundle"),
    userAccessBrandIdentifier: text("user_access_brand_identifier"),

    /** Access token lifetime in seconds. */
    accessTokenTtl: integer("access_token_ttl").notNull().default(300),
    /** Refresh token lifetime in seconds. */
    refreshTokenTtl: integer("refresh_token_ttl").notNull().default(2_592_000),

    authMode: endpointAuthModeEnum("auth_mode").notNull().default("local"),
    consentMode: endpointConsentModeEnum("consent_mode")
      .notNull()
      .default("always"),
    /**
     * Personas are only selectable when this is false. Defaulting to true means
     * a carelessly created endpoint is the safe kind, not the one that hands out
     * password-free logins.
     */
    isProduction: boolean("is_production").notNull().default(true),
    status: endpointStatusEnum("status").notNull().default("active"),

    ...timestamps(),
  },
  (table) => [
    uniqueIndex("endpoints_tenant_id_slug_unique").on(
      table.tenantId,
      table.slug,
    ),
    index("endpoints_tenant_id_idx").on(table.tenantId),
  ],
);

/** A signing key belonging to an endpoint, in one rotation state. */
export const endpointKeys = pgTable(
  "endpoint_keys",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    endpointId: uuid("endpoint_id")
      .notNull()
      .references(() => endpoints.id, { onDelete: "cascade" }),
    /** JWK `kid`, unique within the endpoint so JWKS entries never collide. */
    kid: text("kid").notNull(),
    algorithm: endpointKeyAlgorithmEnum("algorithm").notNull(),
    /** The public half, served verbatim from the endpoint's JWKS. */
    publicJwk: jsonb("public_jwk").$type<Record<string, unknown>>().notNull(),
    /**
     * The private half, AES-256-GCM envelope-encrypted under
     * `SIGNET_MASTER_KEY`. Held as text (base64) rather than `bytea` so a
     * logical dump stays human-transportable; no API ever returns it.
     */
    privateJwkEncrypted: text("private_jwk_encrypted").notNull(),
    status: endpointKeyStatusEnum("status").notNull().default("next"),
    ...createdAt(),
    activatedAt: timestamp("activated_at", { withTimezone: true }),
    retiredAt: timestamp("retired_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("endpoint_keys_endpoint_id_kid_unique").on(
      table.endpointId,
      table.kid,
    ),
    index("endpoint_keys_endpoint_id_status_idx").on(
      table.endpointId,
      table.status,
    ),
  ],
);

/** Upstream OIDC provider configuration for an endpoint in `oidc` auth mode. */
export const idpConfigs = pgTable("idp_configs", {
  /**
   * Primary key as well as foreign key: an endpoint federates to at most one
   * upstream provider, and making that structural removes the need to police
   * it in application code.
   */
  endpointId: uuid("endpoint_id")
    .primaryKey()
    .references(() => endpoints.id, { onDelete: "cascade" }),
  issuer: text("issuer").notNull(),
  /**
   * What to call the provider on the sign-in button.
   *
   * "Continue with St Elsewhere SSO" is a button somebody can act on; "Continue
   * with https://sso.example.org" is a URL an end user has no reason to recognise.
   * Nullable, and the login page falls back to neutral wording rather than
   * exposing the issuer.
   */
  displayName: text("display_name"),
  clientId: text("client_id").notNull(),
  /**
   * AES-256-GCM envelope-encrypted under `SIGNET_MASTER_KEY`. Signet must be
   * able to present this credential upstream, so it is encrypted rather than
   * hashed - the only category of secret here that is not one-way.
   */
  clientSecretEncrypted: text("client_secret_encrypted"),
  scopes: text("scopes").array().notNull().default(["openid", "profile"]),
  claimMappings: jsonb("claim_mappings")
    .$type<IdpClaimMappings>()
    .notNull()
    .default({}),
  /** When the upstream discovery document was last fetched. */
  discoveryCachedAt: timestamp("discovery_cached_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

/**
 * An end user or persona belonging to a tenant.
 *
 * One account per person per tenant, with one username and one password, so a person
 * given access to two of a tenant's endpoints signs in to both with the same
 * credential. Belonging to the tenant admits them to nothing: an account may sign in
 * only at the endpoints an `end_user_endpoints` row names.
 */
export const endUsers = pgTable(
  "end_users",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    username: text("username").notNull(),
    /**
     * Argon2id PHC string, or null for a persona, which has no password by
     * design. Never a recoverable password.
     */
    passwordHash: text("password_hash"),
    displayName: text("display_name").notNull(),
    /** Released as `email` in the ID token and userinfo for the `email` scope. */
    email: text("email"),
    /**
     * Released as `email_verified`. False unless an operator sets it, or an
     * upstream identity provider asserted `email_verified: true`.
     */
    emailVerified: boolean("email_verified").notNull().default(false),
    roles: text("roles").array().notNull().default([]),
    /** Arbitrary attributes a policy may template from. */
    attributes: jsonb("attributes")
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    isPersona: boolean("is_persona").notNull().default(false),
    ...createdAt(),
    disabledAt: timestamp("disabled_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("end_users_tenant_id_username_unique").on(
      table.tenantId,
      table.username,
    ),
    index("end_users_tenant_id_idx").on(table.tenantId),
  ],
);

/**
 * One end user's access to one endpoint of their tenant.
 *
 * The row is the rule that admits the account at the endpoint: no row, no sign-in,
 * no persona in the picker, no refresh. Deleting it cascades the consents, management
 * sessions and in-flight authorizations the account held there, through the
 * composite foreign keys those tables carry to this one.
 *
 * It also carries what only means something on this endpoint. A `fhirUser`
 * reference and a persona's launch context name resources on one endpoint's FHIR
 * server, and two endpoints of a tenant may front different servers, or none.
 */
export const endUserEndpoints = pgTable(
  "end_user_endpoints",
  {
    endUserId: uuid("end_user_id")
      .notNull()
      .references(() => endUsers.id, { onDelete: "cascade" }),
    endpointId: uuid("endpoint_id")
      .notNull()
      .references(() => endpoints.id, { onDelete: "cascade" }),
    /** Relative FHIR reference, e.g. `Practitioner/123`. */
    fhirUserReference: text("fhir_user_reference"),
    /**
     * Launch context pre-set for a persona, so a connectathon endpoint can hand
     * out a working patient context without an EHR. Kept separate from
     * `attributes` because it is a validated `LaunchContext`, not free-form.
     */
    defaultContext: jsonb("default_context").$type<LaunchContext>(),
    ...createdAt(),
  },
  (table) => [
    primaryKey({
      name: "end_user_endpoints_pk",
      columns: [table.endUserId, table.endpointId],
    }),
    index("end_user_endpoints_endpoint_id_idx").on(table.endpointId),
  ],
);

/**
 * A WebAuthn passkey registered against an end user's account.
 *
 * Belongs to the tenant's account rather than to one endpoint, as the password does:
 * a person signs in with it at every endpoint they have access to, and at none they
 * have not - the access row decides that at sign-in, not this table. An account holds
 * up to ten, and only an account with a password holds any: a passkey is an
 * additional way in, never the only one. None of the columns is a secret; see
 * `passkeyCredential` in `./columns.ts`.
 *
 * The relying party is the deployment's hostname, shared by every tenant and by the
 * console, so the credential identifier is unique across the whole table and sign-in
 * refuses one that is not an account of the tenant being signed into.
 */
export const endUserPasskeys = pgTable(
  "end_user_passkeys",
  {
    ...passkeyCredential(),
    endUserId: uuid("end_user_id")
      .notNull()
      .references(() => endUsers.id, { onDelete: "cascade" }),
  },
  (table) => [
    uniqueIndex("end_user_passkeys_credential_id_unique").on(
      table.credentialId,
    ),
    index("end_user_passkeys_end_user_id_idx").on(table.endUserId),
  ],
);

/**
 * An outstanding end user ceremony challenge, minted at one endpoint.
 *
 * Bound to the endpoint that minted it, so a challenge issued for one endpoint's
 * sign-in page cannot be spent at another's. The purpose is one of three:
 *
 *   - `registration`, minted once the current password was checked, and bound to
 *     the account.
 *   - `authentication`, minted for an unauthenticated sign-in or password recovery,
 *     and bound to nobody - a discoverable credential names its account only when
 *     the assertion arrives.
 *   - `reverification`, minted for a signed-in person so a passkey can stand in for
 *     their current password, and bound to the account.
 */
export const endUserPasskeyChallenges = pgTable(
  "end_user_passkey_challenges",
  {
    ...passkeyChallenge(),
    endpointId: uuid("endpoint_id")
      .notNull()
      .references(() => endpoints.id, { onDelete: "cascade" }),
    /** The account a challenge was minted for; null for `authentication`. */
    endUserId: uuid("end_user_id").references(() => endUsers.id, {
      onDelete: "cascade",
    }),
  },
  (table) => [
    uniqueIndex("end_user_passkey_challenges_challenge_unique").on(
      table.challenge,
    ),
    index("end_user_passkey_challenges_endpoint_id_idx").on(table.endpointId),
    index("end_user_passkey_challenges_end_user_id_idx").on(table.endUserId),
    index("end_user_passkey_challenges_expires_at_idx").on(table.expiresAt),
  ],
);

/** An endpoint row as selected. */
export type Endpoint = typeof endpoints.$inferSelect;
/** Values required to insert an endpoint. */
export type NewEndpoint = typeof endpoints.$inferInsert;

/** An endpoint signing key row as selected. */
export type EndpointKey = typeof endpointKeys.$inferSelect;
/** Values required to insert an endpoint signing key. */
export type NewEndpointKey = typeof endpointKeys.$inferInsert;

/** An upstream IdP configuration row as selected. */
export type IdpConfig = typeof idpConfigs.$inferSelect;
/** Values required to insert an upstream IdP configuration. */
export type NewIdpConfig = typeof idpConfigs.$inferInsert;

/** An end user row as selected. */
export type EndUser = typeof endUsers.$inferSelect;
/** Values required to insert an end user. */
export type NewEndUser = typeof endUsers.$inferInsert;

/** An end user's access to one endpoint, as selected. */
export type EndUserEndpoint = typeof endUserEndpoints.$inferSelect;

/**
 * An end user as one endpoint sees them: the tenant's account, with the
 * endpoint-specific fields of the access row that admits them there.
 */
export type EndpointEndUser = EndUser &
  Pick<EndUserEndpoint, "fhirUserReference" | "defaultContext">;

/** An end user's registered passkey, as selected. */
export type EndUserPasskey = typeof endUserPasskeys.$inferSelect;
/** Values required to insert an end user's passkey. */
export type NewEndUserPasskey = typeof endUserPasskeys.$inferInsert;

/** An outstanding end user ceremony challenge, as selected. */
export type EndUserPasskeyChallenge =
  typeof endUserPasskeyChallenges.$inferSelect;
