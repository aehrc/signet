/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The management page's Account security section: the person's passkeys, and
 * changing their password.
 *
 * The account belongs to the tenant rather than to the endpoint whose management page
 * this is, so the section opens by saying that a change here applies everywhere the
 * person signs in with that tenant.
 *
 * Every change asks again for proof that the person at the keyboard owns the account,
 * so a session left open on a shared computer is not enough to take it over: adding or
 * removing a passkey asks for the current password, and changing the password asks for
 * the current one or a passkey gesture in its place.
 *
 * Shown only for an account that can hold credentials. A persona has no password to
 * change and so cannot confirm a passkey, and the server refuses both for it.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { credentialReach, passwordChangeFailure } from "./accountSecurity.js";
import { NewPasswordFields } from "./newPasswordFields.js";
import {
  useAccount,
  useAccountPasskeyOptions,
  useAddAccountPasskey,
  useChangePassword,
  useRemoveAccountPasskey,
} from "./queries.js";
import { usePasswordChoice } from "./usePasswordChoice.js";
import { describeError } from "../api/errors.js";
import { SubmitButton, TextField } from "../components/fields.js";
import { ErrorAlert, InfoAlert, Loading, Panel } from "../components/layout.js";
import { PasskeyManager } from "../passkeys/passkeyManager.js";

interface AccountSecurityProps {
  readonly tenant: string;
  readonly endpoint: string;
}

/** The Account security section of the management page. */
export function AccountSecurity({
  tenant,
  endpoint,
}: Readonly<AccountSecurityProps>) {
  const account = useAccount(tenant, endpoint);
  const options = useAccountPasskeyOptions(tenant, endpoint);
  const register = useAddAccountPasskey(tenant, endpoint);
  const removal = useRemoveAccountPasskey(tenant, endpoint);

  if (account.isPending) {
    return (
      <Panel title="Account security">
        <Loading label="Reading your account…" />
      </Panel>
    );
  }
  if (account.isError) {
    return (
      <Panel title="Account security">
        <ErrorAlert message={describeError(account.error)} />
      </Panel>
    );
  }
  if (!account.data.canManageCredentials) {
    return null;
  }

  return (
    <section aria-labelledby="account-security" className="mt-8">
      <h2
        id="account-security"
        className="text-xl font-semibold tracking-tight"
      >
        Account security
      </h2>
      <p className="text-base-content/70 mt-1 mb-4 text-sm break-words max-sm:text-base">
        {credentialReach(account.data.tenant.name)}
      </p>

      <Panel
        title="Passkeys"
        description="Sign in with your fingerprint, face or device PIN instead of typing your password. A passkey also lets you reset a forgotten password."
      >
        <PasskeyManager
          passkeys={account.data.passkeys}
          pending={false}
          failure={null}
          beginRegistration={options.mutateAsync}
          completeRegistration={register.mutateAsync}
          removePasskey={removal.mutateAsync}
        />
      </Panel>

      <Panel
        title="Password"
        description="Changing your password signs you out of this page everywhere else you are signed in to it. Apps you have allowed keep their access."
      >
        <ChangePasswordForm
          tenant={tenant}
          endpoint={endpoint}
          hasPasskeys={account.data.passkeys.length > 0}
        />
      </Panel>
    </section>
  );
}

interface ChangePasswordFormProps {
  readonly tenant: string;
  readonly endpoint: string;
  /** Whether a passkey can stand in for the current password. */
  readonly hasPasskeys: boolean;
}

/**
 * Changing the password, confirmed by the current one or by a passkey.
 *
 * The new password is checked before anything is sent, so a slip in the confirmation
 * does not spend a passkey gesture on a request that was going to be refused.
 */
function ChangePasswordForm({
  tenant,
  endpoint,
  hasPasskeys,
}: Readonly<ChangePasswordFormProps>) {
  const change = useChangePassword(tenant, endpoint);
  const [usePasskey, setUsePasskey] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const choice = usePasswordChoice();

  // A passkey removed since the form was opened takes the alternative with it.
  const withPasskey = usePasskey && hasPasskeys;
  const failure = passwordChangeFailure(change.error);

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!choice.submit()) {
          return;
        }
        const password = choice.password;
        change.mutate(
          withPasskey
            ? { password, method: "passkey" }
            : { password, method: "password", currentPassword },
          {
            // Cleared on success rather than on submit, so a refusal leaves the
            // values to correct rather than making them be typed again.
            onSuccess: () => {
              setCurrentPassword("");
              choice.clear();
            },
          },
        );
      }}
    >
      {withPasskey ? (
        <p className="text-base-content/70 text-sm max-sm:text-base">
          Your browser will ask you to confirm it is you with one of your
          passkeys, in place of your current password.
        </p>
      ) : (
        <TextField
          label="Current password"
          type="password"
          value={currentPassword}
          onChange={setCurrentPassword}
          error={failure.currentPassword}
          autoComplete="current-password"
          disabled={change.isPending}
          required
        />
      )}
      <NewPasswordFields
        label="New password"
        choice={choice}
        refusal={failure.password}
        disabled={change.isPending}
      />

      {change.isPending && withPasskey ? (
        <InfoAlert>Waiting for your browser…</InfoAlert>
      ) : null}
      {failure.form === undefined ? null : (
        <ErrorAlert message={failure.form} />
      )}
      {change.isSuccess ? (
        <InfoAlert>
          Password changed. Use it from now on wherever you sign in with this
          account.
        </InfoAlert>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <SubmitButton pending={change.isPending}>
          {withPasskey ? "Change password with a passkey" : "Change password"}
        </SubmitButton>
        {hasPasskeys ? (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            disabled={change.isPending}
            onClick={() => {
              change.reset();
              setUsePasskey(!withPasskey);
            }}
          >
            {withPasskey
              ? "Use your current password instead"
              : "Use a passkey instead"}
          </button>
        ) : null}
      </div>
    </form>
  );
}
