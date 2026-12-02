/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The passkey alternative beneath a password form, shown only where the browser can
 * honour it.
 *
 * Shared by every sign-in surface: the console's, the management page's and the
 * authorization page's. Each supplies its own mutation - they post to different routes
 * - and this renders the same button, the same pending state and the same wording for
 * a ceremony that did not complete.
 *
 * Feature-detected rather than always offered: a browser without WebAuthn, or a page
 * served over plain HTTP somewhere other than `localhost`, would raise a prompt that
 * cannot succeed - and a button that never works is worse than no button. The
 * password form above is untouched either way.
 *
 * No username is asked for first. The browser holds the credential and knows which
 * accounts it can sign in, so the person presses one button and verifies themselves;
 * the server never answers "does this account have a passkey?".
 *
 * Author: John Grimes
 */

import { browserSupportsWebAuthn } from "@simplewebauthn/browser";

import { describeCeremonyFailure } from "./wording.js";

interface PasskeySignInButtonProps {
  /** Whether the ceremony, or the request that follows it, is in flight. */
  readonly pending: boolean;
  /** What the last attempt threw, or null when it has not failed. */
  readonly failure: unknown;
  /** Starts the ceremony. */
  readonly onStart: () => void;
}

/** A divider, then a "Sign in with a passkey" button and its outcome. */
export function PasskeySignInButton({
  pending,
  failure,
  onStart,
}: Readonly<PasskeySignInButtonProps>) {
  if (!browserSupportsWebAuthn()) {
    return null;
  }

  return (
    <div>
      <div className="divider text-base-content/50 text-xs">or</div>
      <button
        type="button"
        className="btn btn-primary btn-sm w-full max-sm:min-h-11 max-sm:text-base"
        disabled={pending}
        onClick={onStart}
      >
        {pending ? "Waiting for your browser…" : "Sign in with a passkey"}
      </button>
      {failure === null || failure === undefined ? null : (
        <p
          className="text-base-content/70 mt-2 text-center text-sm max-sm:text-base"
          role="status"
        >
          {describeCeremonyFailure(failure, "sign-in")}
        </p>
      )}
    </div>
  );
}
