-- Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
-- (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.

-- Passkeys for end users, and the ceremony challenges they are registered and
-- presented with.
--
-- A passkey belongs to the tenant's account rather than to one endpoint, as the
-- password does: the account signs in with it at every endpoint it has access to,
-- and the access row, not this table, decides where that is. So end_user_passkeys
-- reaches its tenant through end_users. A challenge is minted at one endpoint and
-- may be spent only there, so end_user_passkey_challenges reaches its tenant
-- through the endpoint - and, when it is bound to an account, through that account
-- too, for the reason end_user_endpoints checks both ends: a foreign key check does
-- not pass through the policies, so a challenge could otherwise be bound to another
-- tenant's account.
--
-- Unlike admin_passkeys, neither table is exempt from the isolation policies. A
-- console identity is a person who may administer several tenants; an end user is
-- an account of one tenant, and every read of these rows happens after the tenant
-- has been resolved from the issuer in the request path. The relying party is the
-- deployment's hostname, shared by every tenant, so credential_id is unique across
-- the whole table, and sign-in refuses a credential that is not an account of the
-- tenant being signed into with access to the endpoint.
--
-- public_key holds base64url COSE bytes in the clear, as admin_passkeys does: a
-- WebAuthn public key is not a secret. The serving role's grants need nothing here;
-- see 0008_passkeys.sql.

CREATE TABLE "end_user_passkey_challenges" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"challenge" text NOT NULL,
	"purpose" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"endpoint_id" uuid NOT NULL,
	"end_user_id" uuid
);
--> statement-breakpoint
CREATE TABLE "end_user_passkeys" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"credential_id" text NOT NULL,
	"public_key" text NOT NULL,
	"counter" bigint DEFAULT 0 NOT NULL,
	"transports" text[] DEFAULT '{}' NOT NULL,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_used_at" timestamp with time zone,
	"end_user_id" uuid NOT NULL
);
--> statement-breakpoint
ALTER TABLE "end_user_passkey_challenges" ADD CONSTRAINT "end_user_passkey_challenges_endpoint_id_endpoints_id_fk" FOREIGN KEY ("endpoint_id") REFERENCES "public"."endpoints"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "end_user_passkey_challenges" ADD CONSTRAINT "end_user_passkey_challenges_end_user_id_end_users_id_fk" FOREIGN KEY ("end_user_id") REFERENCES "public"."end_users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "end_user_passkeys" ADD CONSTRAINT "end_user_passkeys_end_user_id_end_users_id_fk" FOREIGN KEY ("end_user_id") REFERENCES "public"."end_users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "end_user_passkey_challenges_challenge_unique" ON "end_user_passkey_challenges" USING btree ("challenge");--> statement-breakpoint
CREATE INDEX "end_user_passkey_challenges_endpoint_id_idx" ON "end_user_passkey_challenges" USING btree ("endpoint_id");--> statement-breakpoint
CREATE INDEX "end_user_passkey_challenges_end_user_id_idx" ON "end_user_passkey_challenges" USING btree ("end_user_id");--> statement-breakpoint
CREATE INDEX "end_user_passkey_challenges_expires_at_idx" ON "end_user_passkey_challenges" USING btree ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "end_user_passkeys_credential_id_unique" ON "end_user_passkeys" USING btree ("credential_id");--> statement-breakpoint
CREATE INDEX "end_user_passkeys_end_user_id_idx" ON "end_user_passkeys" USING btree ("end_user_id");--> statement-breakpoint
-- Tenant isolation, in the migration that creates the tables. Generated from
-- packages/db/src/rls.ts, which is the reviewable source of these predicates.
alter table end_user_passkeys enable row level security;
--> statement-breakpoint
drop policy if exists signet_tenant_isolation on end_user_passkeys;
--> statement-breakpoint
create policy signet_tenant_isolation on end_user_passkeys for all using (exists (
    select 1 from end_users u
    where u.id = end_user_passkeys.end_user_id
      and u.tenant_id = nullif(current_setting('signet.tenant_id', true), '')::uuid
  ));
--> statement-breakpoint
alter table end_user_passkey_challenges enable row level security;
--> statement-breakpoint
drop policy if exists signet_tenant_isolation on end_user_passkey_challenges;
--> statement-breakpoint
create policy signet_tenant_isolation on end_user_passkey_challenges for all using (exists (
    select 1 from endpoints e
    where e.id = end_user_passkey_challenges.endpoint_id
      and e.tenant_id = nullif(current_setting('signet.tenant_id', true), '')::uuid
  ) and (end_user_passkey_challenges.end_user_id is null or exists (
    select 1 from end_users u
    where u.id = end_user_passkey_challenges.end_user_id
      and u.tenant_id = nullif(current_setting('signet.tenant_id', true), '')::uuid
  )));
