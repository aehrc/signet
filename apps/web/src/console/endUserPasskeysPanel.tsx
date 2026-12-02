/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A local account's passkeys, as its administrator sees them.
 *
 * Read and remove, never register: a passkey is created on the person's own device,
 * from their management page, and an administrator who could add one would be able
 * to sign in as them. Removing one is what an administrator needs when a device is
 * lost or handed on - the person's password still works, so it cannot lock them out.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { useConsoleContext } from "./useConsole.js";
import { describeError } from "../api/errors.js";
import { useEndUserPasskeys, useRemoveEndUserPasskey } from "../api/queries.js";
import {
  EmptyState,
  ErrorAlert,
  InfoAlert,
  Loading,
  Panel,
} from "../components/layout.js";
import { PasskeyTable } from "../passkeys/passkeyManager.js";
import { passkeyCountLabel } from "../passkeys/wording.js";

import type { EndUserView } from "../api/types.js";

interface EndUserPasskeysPanelProps {
  readonly user: EndUserView;
  /** Whether the reader may remove passkeys. */
  readonly mayWrite: boolean;
}

/** The Passkeys panel of a local account's detail page. */
export function EndUserPasskeysPanel({
  user,
  mayWrite,
}: Readonly<EndUserPasskeysPanelProps>) {
  const { tenant } = useConsoleContext();
  const passkeys = useEndUserPasskeys(tenant, user.id);
  const removal = useRemoveEndUserPasskey(tenant, user.id);
  const [removed, setRemoved] = useState<string | undefined>();

  return (
    <Panel
      title="Passkeys"
      description="Passkeys this person has registered from their management page. They work at every endpoint the account has access to. Only the person can add one; removing one leaves their password working."
    >
      {passkeys.isPending ? <Loading label="Reading the passkeys…" /> : null}
      {passkeys.isError ? (
        <ErrorAlert message={describeError(passkeys.error)} />
      ) : null}
      {removal.isPending ? <Loading label="Removing the passkey…" /> : null}
      {removal.isError ? (
        <ErrorAlert
          message={`The passkey could not be removed: ${describeError(removal.error)}`}
        />
      ) : null}
      {removal.isSuccess && removed !== undefined ? (
        <InfoAlert>
          Removed &ldquo;{removed}&rdquo;. It no longer signs in.
        </InfoAlert>
      ) : null}

      {passkeys.isSuccess && passkeys.data.length === 0 ? (
        <EmptyState
          title="No passkeys"
          description="This person signs in with their password only. They can add a passkey from the management page of any endpoint they have access to."
        />
      ) : null}
      {passkeys.isSuccess && passkeys.data.length > 0 ? (
        <>
          <PasskeyTable
            passkeys={passkeys.data}
            disabled={removal.isPending}
            onRemove={
              mayWrite
                ? (passkey) => {
                    // A native confirm, as for deleting the user: rare,
                    // destructive, and not dismissable by a stray click.
                    if (
                      globalThis.confirm(
                        `Remove the passkey "${passkey.name}" from ${user.username}? It stops signing them in immediately.`,
                      )
                    ) {
                      setRemoved(passkey.name);
                      removal.mutate(passkey.id);
                    }
                  }
                : undefined
            }
          />
          <span className="text-base-content/60 text-xs max-sm:text-base">
            {passkeyCountLabel(passkeys.data.length)}
          </span>
        </>
      ) : null}
    </Panel>
  );
}
