/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The account menu in the console header.
 *
 * The header used to show an email and a sign-out button side by side, which was
 * fine while signing out was the only thing a person could do to their own account.
 * Passkeys are the second, and a second bare button in the header would start a
 * pattern that ends with five of them, so the two are gathered under the name of
 * whoever is signed in.
 *
 * A personal access token has no account menu to open - it is not a person, holds no
 * password and cannot manage passkeys - so it gets the sign-out button on its own.
 *
 * Author: John Grimes
 */

import { CircleUserIcon, KeyRoundIcon, LogOutIcon } from "lucide-react";

import { MenuButton } from "../components/menu.js";

import type { ReactNode } from "react";

interface AccountMenuProps {
  /** What to show as the menu's label: an email, or a token's name. */
  readonly label: string;
  /** Opens the passkey dialog. Absent for a caller who is not a person. */
  readonly onManagePasskeys?: () => void;
  readonly onSignOut: () => void;
  /** True while the sign-out request is in flight. */
  readonly signingOut: boolean;
}

/**
 * The trigger and its menu, or a bare sign-out button where there is no menu.
 *
 * @returns The account menu for the console's top bar.
 */
export function AccountMenu({
  label,
  onManagePasskeys,
  onSignOut,
  signingOut,
}: Readonly<AccountMenuProps>): ReactNode {
  if (onManagePasskeys === undefined) {
    return (
      <>
        <span className="mere-hint signet-truncate">{label}</span>
        <button
          type="button"
          className="mere-btn mere-btn-quiet"
          disabled={signingOut}
          aria-busy={signingOut ? true : undefined}
          onClick={onSignOut}
        >
          Sign out
        </button>
      </>
    );
  }

  return (
    <MenuButton
      label={`Account menu for ${label}`}
      trigger={
        <>
          <CircleUserIcon className="mere-icon" />
          <span className="signet-account-label signet-truncate">{label}</span>
        </>
      }
      end
      items={[
        {
          key: "passkeys",
          label: "Passkeys",
          icon: <KeyRoundIcon className="mere-icon" />,
          onSelect: onManagePasskeys,
        },
        {
          key: "sign-out",
          label: signingOut ? "Signing out" : "Sign out",
          icon: <LogOutIcon className="mere-icon" />,
          onSelect: onSignOut,
          disabled: signingOut,
        },
      ]}
    />
  );
}
