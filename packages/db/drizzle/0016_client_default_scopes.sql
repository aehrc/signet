-- Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
-- (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.

-- The scopes an OAuth endpoint's client is taken to ask for when a request sends no
-- scope parameter. Empty, the default, means scope is required, as before. The
-- clients table already carries its tenant isolation policy.
ALTER TABLE "clients" ADD COLUMN "default_scopes" text[] DEFAULT '{}' NOT NULL;
