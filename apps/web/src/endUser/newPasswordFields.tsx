/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A new password and its confirmation, as every end-user form that sets one asks for
 * them: the invitation page, password recovery, and a signed-in password change.
 *
 * One component so the three cannot drift in what they ask, how they describe the
 * length bound, or which autocomplete hint they give a password manager.
 *
 * Author: John Grimes
 */

import { END_USER_PASSWORD_MIN_LENGTH } from "@signet/contracts";

import { TextField } from "../components/fields.js";

import type { PasswordChoice } from "./usePasswordChoice.js";

interface NewPasswordFieldsProps {
  /** The label of the first field, which reads differently where one is replaced. */
  readonly label: string;
  /** The values and their problems, from `usePasswordChoice`. */
  readonly choice: PasswordChoice;
  /** The server's refusal of the new password, shown when the client found none. */
  readonly refusal?: string | undefined;
  /** Added after the length bound, to say how far the password reaches. */
  readonly reach?: string;
  readonly disabled?: boolean;
}

/** The two fields that choose a password. */
export function NewPasswordFields({
  label,
  choice,
  refusal,
  reach,
  disabled,
}: Readonly<NewPasswordFieldsProps>) {
  const bound = `At least ${String(END_USER_PASSWORD_MIN_LENGTH)} characters.`;
  return (
    <>
      <TextField
        label={label}
        type="password"
        value={choice.password}
        onChange={choice.setPassword}
        error={choice.issues.password ?? refusal}
        hint={reach === undefined ? bound : `${bound} ${reach}`}
        autoComplete="new-password"
        disabled={disabled === true}
        required
      />
      <TextField
        label={`Confirm ${label.toLowerCase()}`}
        type="password"
        value={choice.confirmation}
        onChange={choice.setConfirmation}
        error={choice.issues.confirmation}
        autoComplete="new-password"
        disabled={disabled === true}
        required
      />
    </>
  );
}
