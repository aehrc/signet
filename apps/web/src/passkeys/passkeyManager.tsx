/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Managing your own passkeys: the list, registering one, and removing one.
 *
 * Shared by the console's passkey dialog and the Account security section of an end
 * user's management page. The two differ only in which routes they call, so each
 * supplies the three requests and this renders the rest - one implementation of the
 * ceremony and its states rather than two that drift.
 *
 * Two things a reader has to be able to tell apart, and the whole design of the
 * states here follows from them: whether the browser is waiting for them, and why
 * something was refused. So every operation reports its own state - pending while
 * the ceremony runs, an explicit sentence for each way it can fail, and a
 * confirmation when it worked - and the sentences come from `./wording.js`, which is
 * tested on its own.
 *
 * Author: John Grimes
 */

import { TrashIcon } from "@primer/octicons-react";
import { startRegistration } from "@simplewebauthn/browser";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";

import {
  describeCeremonyFailure,
  passkeyCountLabel,
  registrationBlockedReason,
} from "./wording.js";
import { describeError } from "../api/errors.js";
import { SubmitButton, TextField } from "../components/fields.js";
import {
  EmptyState,
  ErrorAlert,
  InfoAlert,
  Loading,
} from "../components/layout.js";
import { formatInstant } from "../formatting/values.js";

import type {
  PasskeyRegistration,
  PasskeyRemoval,
  PasskeyView,
} from "../api/types.js";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";

/** The requests a passkey manager makes, which is all that differs between surfaces. */
export interface PasskeyRequests {
  /** Confirms the current password and returns the options for the ceremony. */
  readonly beginRegistration: (
    password: string,
  ) => Promise<PublicKeyCredentialCreationOptionsJSON>;
  /** Stores the passkey the browser created, returning it as stored. */
  readonly completeRegistration: (
    registration: PasskeyRegistration,
  ) => Promise<PasskeyView>;
  /** Removes a passkey, confirming the current password. */
  readonly removePasskey: (removal: PasskeyRemoval) => Promise<void>;
}

interface PasskeyManagerProps extends PasskeyRequests {
  /** The account's passkeys, once read. */
  readonly passkeys: readonly PasskeyView[];
  /** Whether the list is still being read. */
  readonly pending: boolean;
  /** Why the list could not be read, or null. */
  readonly failure: unknown;
}

/** What the manager is doing, so only one form is open at a time. */
type Mode =
  | { readonly kind: "list" }
  | { readonly kind: "register" }
  | { readonly kind: "remove"; readonly passkey: PasskeyView };

/** The passkey list with its register and remove forms. */
export function PasskeyManager({
  passkeys,
  pending,
  failure,
  beginRegistration,
  completeRegistration,
  removePasskey,
}: Readonly<PasskeyManagerProps>) {
  const [mode, setMode] = useState<Mode>({ kind: "list" });
  const [notice, setNotice] = useState<string | undefined>();

  /** Returns to the list, clearing whatever the last form was saying. */
  const backToList = (message?: string) => {
    setMode({ kind: "list" });
    setNotice(message);
  };

  return (
    <div className="flex flex-col gap-4">
      {notice === undefined ? null : <InfoAlert>{notice}</InfoAlert>}

      {mode.kind === "register" ? (
        <RegisterForm
          count={passkeys.length}
          beginRegistration={beginRegistration}
          completeRegistration={completeRegistration}
          onCancel={() => {
            backToList();
          }}
          onRegistered={(name) => {
            backToList(`Registered "${name}".`);
          }}
        />
      ) : null}

      {mode.kind === "remove" ? (
        <RemoveForm
          passkey={mode.passkey}
          removePasskey={removePasskey}
          onCancel={() => {
            backToList();
          }}
          onRemoved={(name) => {
            backToList(`Removed "${name}". It will not sign you in again.`);
          }}
        />
      ) : null}

      {mode.kind === "list" ? (
        <PasskeyList
          pending={pending}
          failure={failure}
          passkeys={passkeys}
          onRegister={() => {
            setNotice(undefined);
            setMode({ kind: "register" });
          }}
          onRemove={(passkey) => {
            setNotice(undefined);
            setMode({ kind: "remove", passkey });
          }}
        />
      ) : null}
    </div>
  );
}

interface PasskeyTableProps {
  readonly passkeys: readonly PasskeyView[];
  /** Offers a remove button on each row; omitted, the table is read-only. */
  readonly onRemove?: ((passkey: PasskeyView) => void) | undefined;
  /** Disables the remove buttons, while a removal is in flight. */
  readonly disabled?: boolean | undefined;
}

/**
 * The passkeys as a table: name, created, last used.
 *
 * Also what the console's user page shows of an end user's passkeys, where an
 * administrator may remove one but never register one.
 */
export function PasskeyTable({
  passkeys,
  onRemove,
  disabled,
}: Readonly<PasskeyTableProps>) {
  return (
    <div className="overflow-x-auto">
      <table className="table table-sm">
        <thead>
          <tr>
            <th>Name</th>
            <th>Created</th>
            <th>Last used</th>
            {onRemove === undefined ? null : <th />}
          </tr>
        </thead>
        <tbody>
          {passkeys.map((passkey) => (
            <tr key={passkey.id}>
              <td className="break-words">{passkey.name}</td>
              <td>{formatInstant(passkey.createdAt)}</td>
              <td>{formatInstant(passkey.lastUsedAt)}</td>
              {onRemove === undefined ? null : (
                <td className="text-right">
                  {/* An icon and nothing else, so it is given a width as well as
                      a height below `sm`: a button with no text is as wide as
                      its padding. */}
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs text-error tooltip max-sm:min-h-11 max-sm:min-w-11"
                    data-tip="Remove"
                    aria-label={`Remove ${passkey.name}`}
                    disabled={disabled === true}
                    onClick={() => {
                      onRemove(passkey);
                    }}
                  >
                    <TrashIcon />
                  </button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface PasskeyListProps {
  readonly pending: boolean;
  readonly failure: unknown;
  readonly passkeys: readonly PasskeyView[];
  readonly onRegister: () => void;
  readonly onRemove: (passkey: PasskeyView) => void;
}

/** The registered passkeys, or an explanation of what one is. */
function PasskeyList({
  pending,
  failure,
  passkeys,
  onRegister,
  onRemove,
}: Readonly<PasskeyListProps>) {
  if (pending) {
    return <Loading label="Reading your passkeys…" />;
  }
  if (failure !== null && failure !== undefined) {
    // Not a ceremony: reading the list raises no browser prompt, so the only
    // thing that can arrive here is the server's own refusal.
    return <ErrorAlert message={describeError(failure)} />;
  }

  const blocked = registrationBlockedReason(passkeys.length);
  const register = (
    <button
      type="button"
      className="btn btn-primary btn-sm max-sm:min-h-11 max-sm:text-base"
      disabled={blocked !== undefined}
      onClick={onRegister}
    >
      Register a passkey
    </button>
  );

  if (passkeys.length === 0) {
    return (
      <EmptyState
        title="No passkeys yet"
        description="A passkey is a credential your device holds - a fingerprint, a face or a PIN unlocks it, and nothing is typed. It cannot be phished, because it only works on this site."
        action={register}
      />
    );
  }

  return (
    <>
      <PasskeyTable passkeys={passkeys} onRemove={onRemove} />
      <div className="flex flex-wrap items-center justify-between gap-3">
        {register}
        <span className="text-base-content/60 text-xs max-sm:text-base">
          {passkeyCountLabel(passkeys.length)}
        </span>
      </div>
      {blocked === undefined ? null : (
        <p className="text-base-content/70 text-xs max-sm:text-base">
          {blocked}
        </p>
      )}
    </>
  );
}

/** A form's Cancel button, beside its submit button. */
function CancelButton({
  disabled,
  onCancel,
}: Readonly<{ readonly disabled: boolean; readonly onCancel: () => void }>) {
  return (
    <button
      type="button"
      className="btn btn-ghost btn-sm max-sm:min-h-11 max-sm:text-base"
      disabled={disabled}
      onClick={onCancel}
    >
      Cancel
    </button>
  );
}

interface RegisterFormProps extends Pick<
  PasskeyRequests,
  "beginRegistration" | "completeRegistration"
> {
  readonly count: number;
  readonly onCancel: () => void;
  readonly onRegistered: (name: string) => void;
}

/**
 * Confirming the password, naming the passkey, and running the ceremony.
 *
 * Three requests in one submission, and the order matters: the password is checked
 * before the browser prompt is raised, so a mistyped one is refused without spending
 * somebody's fingerprint on a request that was going to fail.
 */
function RegisterForm({
  count,
  beginRegistration,
  completeRegistration,
  onCancel,
  onRegistered,
}: Readonly<RegisterFormProps>) {
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [waiting, setWaiting] = useState(false);
  const registration = useMutation({
    mutationFn: async () => {
      const creation = await beginRegistration(password);
      setWaiting(true);
      try {
        const response = await startRegistration({ optionsJSON: creation });
        return await completeRegistration({
          name: name.trim() === "" ? null : name.trim(),
          response,
        });
      } finally {
        setWaiting(false);
      }
    },
    onSuccess: (passkey) => {
      onRegistered(passkey.name);
    },
  });

  const pending = registration.isPending;

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        registration.mutate();
      }}
    >
      <h3 className="font-medium">Register a passkey</h3>
      <p className="text-base-content/70 text-sm max-sm:text-base">
        Confirm your password, then your browser will ask you to create the
        passkey.
      </p>

      <TextField
        label="Current password"
        type="password"
        value={password}
        onChange={setPassword}
        autoComplete="current-password"
        disabled={pending}
        required
      />
      <TextField
        label="Passkey name"
        value={name}
        onChange={setName}
        hint={`Something you will recognise later. Left blank, it is named "Passkey ${String(count + 1)}".`}
        disabled={pending}
      />

      {waiting ? <InfoAlert>Waiting for your browser…</InfoAlert> : null}
      {registration.error === null ? null : (
        <ErrorAlert
          message={describeCeremonyFailure(registration.error, "registration")}
        />
      )}

      <div className="mt-2 flex flex-wrap items-center gap-3">
        <SubmitButton pending={pending}>Create passkey</SubmitButton>
        <CancelButton disabled={pending} onCancel={onCancel} />
      </div>
    </form>
  );
}

interface RemoveFormProps extends Pick<PasskeyRequests, "removePasskey"> {
  readonly passkey: PasskeyView;
  readonly onCancel: () => void;
  readonly onRemoved: (name: string) => void;
}

/** Confirming the password before a passkey stops working. */
function RemoveForm({
  passkey,
  removePasskey,
  onCancel,
  onRemoved,
}: Readonly<RemoveFormProps>) {
  const [password, setPassword] = useState("");
  const removal = useMutation({
    mutationFn: async () => {
      await removePasskey({ passkeyId: passkey.id, password });
    },
    onSuccess: () => {
      onRemoved(passkey.name);
    },
  });

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        removal.mutate();
      }}
    >
      <h3 className="font-medium">Remove &ldquo;{passkey.name}&rdquo;</h3>
      <p className="text-base-content/70 text-sm max-sm:text-base">
        It stops working immediately. Your password still signs you in, so
        removing your last passkey cannot lock you out.
      </p>

      <TextField
        label="Current password"
        type="password"
        value={password}
        onChange={setPassword}
        autoComplete="current-password"
        disabled={removal.isPending}
        required
      />

      {/* Removal raises no browser prompt: a wrong password and a passkey that is
          already gone are the only ways this fails, and the server words both. */}
      {removal.error === null ? null : (
        <ErrorAlert message={describeError(removal.error)} />
      )}

      <div className="mt-2 flex flex-wrap items-center gap-3">
        <SubmitButton pending={removal.isPending}>Remove passkey</SubmitButton>
        <CancelButton disabled={removal.isPending} onCancel={onCancel} />
      </div>
    </form>
  );
}
