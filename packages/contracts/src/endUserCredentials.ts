/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * What the management page sends to change or recover an end user's password.
 *
 * Adding and removing a passkey use the console's own schemas -
 * `passkeyPasswordSchema` and `passkeyRegistrationSchema` - because they are the same
 * requests about a different account. The two here are specific to end users: a
 * signed-in password change, proved with the current password or a passkey, and a
 * forgotten-password recovery, proved with a passkey alone.
 *
 * The new password carries the same bounds as an administrator setting one, so a
 * password the page accepted is never one the server then refuses.
 *
 * Author: John Grimes
 */

import { passwordChangeProof } from "@signet/core";

import {
  passkeyAuthenticationSchema,
  passkeyPasswordSchema,
} from "./admin/passkeys.js";
import { endUserPasswordSchema } from "./admin/users.js";

import type { z } from "zod";

/**
 * Changing the password while signed in.
 *
 * Exactly one proof: the current password, or a passkey assertion from a challenge
 * the server minted for this account. Which one is decided by `passwordChangeProof`
 * in `@signet/core`, the same function the server reads the body with.
 */
export const passwordChangeSchema = endUserPasswordSchema
  .extend({
    currentPassword: passkeyPasswordSchema.shape.password.optional(),
    /** `AuthenticationResponseJSON`, as produced by `@simplewebauthn/browser`. */
    assertion: passkeyAuthenticationSchema.optional(),
  })
  .refine((value) => passwordChangeProof(value) !== undefined, {
    path: ["currentPassword"],
    message: "Supply either the current password or a passkey, not both",
  });

/**
 * Recovering a forgotten password with a passkey.
 *
 * One request carrying both the new password and the assertion, so recovery costs one
 * gesture. The password is validated with the rest of the body, before the assertion
 * is verified, so a password that is too short does not spend the challenge.
 */
export const passwordRecoverySchema = endUserPasswordSchema.extend({
  /** `AuthenticationResponseJSON`, as produced by `@simplewebauthn/browser`. */
  assertion: passkeyAuthenticationSchema,
});

export type PasswordChange = z.infer<typeof passwordChangeSchema>;
export type PasswordRecovery = z.infer<typeof passwordRecoverySchema>;
