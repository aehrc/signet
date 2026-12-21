/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Managing your own passkeys, in a dialog over whatever page is showing.
 *
 * A dialog rather than a page, and the reason is the same one that put it behind the
 * account menu: a passkey belongs to the person, not to a tenant, and every console
 * page below the top bar is about one tenant. A route for it would have to sit
 * somewhere in that hierarchy and mean something different from everything beside
 * it.
 *
 * The list and its forms are `PasskeyManager`, shared with the end user's
 * management page; this supplies the console's own routes and the modal around it.
 *
 * Author: John Grimes
 */

import {
  usePasskeys,
  useRegisterPasskey,
  useRegisterPasskeyOptions,
  useRemovePasskey,
} from "../api/queries.js";
import { Dialog } from "../components/dialog.js";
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
    <Dialog title="Passkeys" onClose={onClose}>
      <p>
        Sign in to the console without typing your password. Passkeys belong to
        your account and work across all of your tenants.
      </p>
      <PasskeyManager
        passkeys={passkeys.data ?? []}
        pending={passkeys.isPending}
        failure={passkeys.error}
        beginRegistration={options.mutateAsync}
        completeRegistration={register.mutateAsync}
        removePasskey={removal.mutateAsync}
      />
    </Dialog>
  );
}
