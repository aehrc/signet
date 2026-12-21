/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A button holding one icon, with its name shown as a Mere tooltip.
 *
 * The name is the button's `aria-label`; the tooltip repeats it for a sighted
 * pointer or keyboard user, and is hidden from assistive technology so it is not
 * read twice. Mere shows the tooltip on hover and on keyboard focus; the project
 * supplies dismissal, which here is Escape, cleared again when the pointer or
 * focus leaves.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import type { ReactNode } from "react";

interface IconButtonProps {
  /** The button's accessible name, also shown as its tooltip. */
  readonly label: string;
  /** A Lucide icon with the `mere-icon` class. */
  readonly icon: ReactNode;
  readonly onClick: () => void;
  readonly disabled?: boolean;
}

/**
 * A quiet, small, icon-only button with a tooltip.
 *
 * @returns The button inside a Mere anchor that positions its tooltip.
 */
export function IconButton({
  label,
  icon,
  onClick,
  disabled,
}: Readonly<IconButtonProps>) {
  const [dismissed, setDismissed] = useState(false);
  const restore = () => {
    setDismissed(false);
  };

  return (
    <div className="mere-anchor" onMouseLeave={restore} onBlur={restore}>
      <button
        type="button"
        className="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"
        aria-label={label}
        disabled={disabled}
        onClick={onClick}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            setDismissed(true);
          }
        }}
      >
        {icon}
      </button>
      <span className="mere-tooltip" aria-hidden="true" hidden={dismissed}>
        {label}
      </span>
    </div>
  );
}
