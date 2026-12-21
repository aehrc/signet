/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Signing in to the management page, and recovering a forgotten password.
 *
 * Three ways in: a username and password, a passkey, or - for somebody who has
 * forgotten their password but holds a passkey - choosing a new password and
 * confirming it with the passkey. The last is one request and one gesture: the passkey
 * that proves who the person is also opens their session, so they arrive signed in.
 *
 * Recovery needs a passkey because there is nothing else to prove identity with:
 * Signet sends no email. Somebody without one is told to ask for a new invitation
 * link, which is how an administrator resets a password.
 *
 * Author: John Grimes
 */

import { browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { useState } from "react";

import { NewPasswordFields } from "./newPasswordFields.js";
import {
  useManagePasskeySignIn,
  useManageSignIn,
  useRecoverPassword,
} from "./queries.js";
import { usePasswordChoice } from "./usePasswordChoice.js";
import { describeError, issuesByField } from "../api/errors.js";
import { CentredShell } from "../components/appShell.js";
import { SubmitButton, TextField } from "../components/fields.js";
import { ErrorAlert, InfoAlert } from "../components/layout.js";
import { PasskeySignInButton } from "../passkeys/passkeySignInButton.js";
import { describeCeremonyFailure } from "../passkeys/wording.js";

/** What somebody without a passkey has to do instead. */
const NO_PASSKEY =
  "If you have not added a passkey to your account, ask whoever manages your account for a new invitation link. Opening it lets you choose a new password.";

interface ManageSignInProps {
  readonly tenant: string;
  readonly endpoint: string;
  /** Called once a recovered password has signed the person in. */
  readonly onRecovered: () => void;
}

/** Signing in to the management page, or recovering a forgotten password. */
export function ManageSignIn({
  tenant,
  endpoint,
  onRecovered,
}: Readonly<ManageSignInProps>) {
  const [recovering, setRecovering] = useState(false);

  return recovering ? (
    <RecoverPassword
      tenant={tenant}
      endpoint={endpoint}
      onRecovered={onRecovered}
      onBack={() => {
        setRecovering(false);
      }}
    />
  ) : (
    <SignIn
      tenant={tenant}
      endpoint={endpoint}
      onForgotten={() => {
        setRecovering(true);
      }}
    />
  );
}

interface SignInProps {
  readonly tenant: string;
  readonly endpoint: string;
  readonly onForgotten: () => void;
}

/** The sign-in form, with the passkey alternative beneath it. */
function SignIn({ tenant, endpoint, onForgotten }: Readonly<SignInProps>) {
  const signIn = useManageSignIn(tenant, endpoint);
  const passkeySignIn = useManagePasskeySignIn(tenant, endpoint);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  return (
    <CentredShell
      title="Your app access"
      subtitle="Sign in to see which apps can use your record, and to withdraw any of them."
    >
      <form
        className="mere-form"
        onSubmit={(event) => {
          event.preventDefault();
          signIn.mutate({ username, password });
        }}
      >
        <TextField
          label="Username"
          value={username}
          onChange={setUsername}
          autoComplete="username"
          required
        />
        <TextField
          label="Password"
          type="password"
          value={password}
          onChange={setPassword}
          autoComplete="current-password"
          required
        />
        {signIn.error === null ? null : (
          <ErrorAlert message={describeError(signIn.error)} />
        )}
        <div>
          <SubmitButton pending={signIn.isPending}>Sign in</SubmitButton>
        </div>
      </form>
      <SwitchButton onClick={onForgotten}>Forgot your password?</SwitchButton>
      <PasskeySignInButton
        pending={passkeySignIn.isPending}
        failure={passkeySignIn.error}
        onStart={() => {
          passkeySignIn.mutate();
        }}
      />
    </CentredShell>
  );
}

interface RecoverPasswordProps {
  readonly tenant: string;
  readonly endpoint: string;
  readonly onRecovered: () => void;
  readonly onBack: () => void;
}

/**
 * Choosing a new password, then confirming it with a passkey.
 *
 * The password is checked before the browser prompt is raised, so a typing slip in
 * the confirmation is caught without spending the gesture.
 */
function RecoverPassword({
  tenant,
  endpoint,
  onRecovered,
  onBack,
}: Readonly<RecoverPasswordProps>) {
  const recovery = useRecoverPassword(tenant, endpoint, onRecovered);
  const choice = usePasswordChoice();

  // The server's own bound on the new password belongs under that field; anything
  // else - a refused passkey, a dismissed prompt - is about the form as a whole.
  const passwordRefusal = issuesByField(recovery.error)["password"];
  const supported = browserSupportsWebAuthn();

  return (
    <CentredShell
      title="Reset your password"
      subtitle="Choose a new password, then confirm it is you with a passkey. You will be signed in once it is set."
    >
      {supported ? (
        <form
          className="mere-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (choice.submit()) {
              recovery.mutate(choice.password);
            }
          }}
        >
          <NewPasswordFields
            label="New password"
            choice={choice}
            refusal={passwordRefusal}
            reach="It replaces your password everywhere you use this account."
            disabled={recovery.isPending}
          />
          {recovery.isPending ? (
            <InfoAlert>Waiting for your browser…</InfoAlert>
          ) : null}
          {recovery.error === null || passwordRefusal !== undefined ? null : (
            <ErrorAlert
              message={describeCeremonyFailure(recovery.error, "sign-in")}
            />
          )}
          <div>
            <SubmitButton pending={recovery.isPending}>
              Continue with a passkey
            </SubmitButton>
          </div>
        </form>
      ) : (
        <InfoAlert>
          This browser cannot use passkeys, so a forgotten password cannot be
          reset from here.
        </InfoAlert>
      )}
      <p>{NO_PASSKEY}</p>
      <SwitchButton disabled={recovery.isPending} onClick={onBack}>
        Back to sign in
      </SwitchButton>
    </CentredShell>
  );
}

/**
 * The way between signing in and recovering a password: a quiet button, so it
 * does not compete with the form's own, at its content's width rather than
 * stretched across the panel.
 *
 * @returns The button in a block of its own.
 */
function SwitchButton({
  children,
  disabled,
  onClick,
}: Readonly<{
  readonly children: string;
  readonly disabled?: boolean;
  readonly onClick: () => void;
}>) {
  return (
    <div>
      <button
        type="button"
        className="mere-btn mere-btn-quiet"
        disabled={disabled}
        onClick={onClick}
      >
        {children}
      </button>
    </div>
  );
}
