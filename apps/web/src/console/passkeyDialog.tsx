/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Managing your own passkeys, in a dialog over whatever page is showing.
 *
 * A dialog rather than a page, and the reason is the same one that put it behind the
 * account menu: a passkey belongs to the person, not to a tenant, and every console
 * page below the header is about one tenant. A route for it would have to sit
 * somewhere in that hierarchy and mean something different from everything beside
 * it.
 *
 * The list and its forms are `PasskeyManager`, shared with the end user's
 * management page; this supplies the console's own routes and the modal around it.
 *
 * Author: John Grimes
 */

import { XIcon } from "@primer/octicons-react";

import {
  usePasskeys,
  useRegisterPasskey,
  useRegisterPasskeyOptions,
  useRemovePasskey,
} from "../api/queries.js";
import { PasskeyManager } from "../passkeys/passkeyManager.js";

interface PasskeyDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
}

/** The passkey management dialog. */
export function PasskeyDialog({ open, onClose }: Readonly<PasskeyDialogProps>) {
  const passkeys = usePasskeys(open);
  const options = useRegisterPasskeyOptions();
  const register = useRegisterPasskey();
  const removal = useRemovePasskey();

  // Unmounting the manager on close is what returns it to the list next time.
  if (!open) {
    return null;
  }

  return (
    <div className="modal modal-open" role="dialog" aria-modal="true">
      {/* The dialog is its own container, so the panel-wide button sizing does
          not reach into it: below `sm` its own controls are bumped to 44px
          here, and its padding narrowed so the box fits a 360px viewport.

          Both dimensions, not only the height. Two of the dialog's controls are
          an icon and nothing else - the close button below and the remove button
          on each row of the list - and a button with no text is as wide as its
          padding: `btn-sm` comes out 42px and `btn-xs` 32px, both under the 44px
          FR-003 asks for however tall they are made. That is the same pair
          `appShell.tsx` and `layout.tsx` carry on their own icon-only buttons. */}
      <div className="modal-box max-w-2xl max-sm:p-4 max-sm:[&_.btn]:min-h-11 max-sm:[&_.btn]:min-w-11">
        <div className="mb-1 flex items-start justify-between gap-4">
          <h2 className="text-lg font-semibold">Passkeys</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-label="Close"
            onClick={onClose}
          >
            <XIcon />
          </button>
        </div>
        <p className="text-base-content/70 mb-4 text-sm max-sm:text-base">
          Sign in to the console without typing your password. Passkeys belong
          to your account and work across all of your tenants.
        </p>

        <PasskeyManager
          passkeys={passkeys.data ?? []}
          pending={passkeys.isPending}
          failure={passkeys.error}
          beginRegistration={options.mutateAsync}
          completeRegistration={register.mutateAsync}
          removePasskey={removal.mutateAsync}
        />
      </div>
      <button
        type="button"
        className="modal-backdrop"
        aria-label="Close"
        onClick={onClose}
      />
    </div>
  );
}
