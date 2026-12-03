/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The state of a form that chooses a new password: the password, its confirmation, and
 * whether their problems are shown yet.
 *
 * Problems are shown from the first submit on, not while the first password is still
 * being typed and the confirmation is necessarily different. The judgement itself is
 * `passwordChoiceIssues`; this only holds the values it judges.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { choiceIsAcceptable, passwordChoiceIssues } from "./passwordChoice.js";

import type { PasswordChoiceIssues } from "./passwordChoice.js";

/** A password being chosen, as {@link usePasswordChoice} holds it. */
export interface PasswordChoice {
  readonly password: string;
  readonly confirmation: string;
  readonly setPassword: (value: string) => void;
  readonly setConfirmation: (value: string) => void;
  /** The problems to show: none until the form has been submitted once. */
  readonly issues: PasswordChoiceIssues;
  /** Marks the form submitted, and says whether the choice can be sent. */
  readonly submit: () => boolean;
  /** Empties both fields and hides the problems again, after a successful change. */
  readonly clear: () => void;
}

/**
 * Holds a password being chosen.
 *
 * @returns The values, their setters, and the problems to show.
 */
export function usePasswordChoice(): PasswordChoice {
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [submitted, setSubmitted] = useState(false);

  return {
    password,
    confirmation,
    setPassword,
    setConfirmation,
    issues: submitted ? passwordChoiceIssues(password, confirmation) : {},
    submit: () => {
      setSubmitted(true);
      return choiceIsAcceptable(password, confirmation);
    },
    clear: () => {
      setPassword("");
      setConfirmation("");
      setSubmitted(false);
    },
  };
}
