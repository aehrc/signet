/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Mere's dialog: a native `<dialog>` opened with `showModal()`.
 *
 * The browser does the work a modal needs - it traps focus, closes on Escape,
 * makes the page behind inert and returns focus to the opener - so the component
 * is only the markup and the call that opens it. A caller mounts it to open it
 * and unmounts it to close it. Escape and the close button both close the dialog
 * natively, which is what returns focus to the opener, and the `close` event that
 * follows reports through `onClose` so the caller can unmount it.
 *
 * Author: John Grimes
 */

import { XIcon } from "lucide-react";
import { useEffect, useId, useRef } from "react";

import type { ReactNode } from "react";

interface DialogProps {
  /** Names the action and its object, and names the dialog. */
  readonly title: string;
  /** Called once the dialog has closed, by Escape or by the close button. */
  readonly onClose: () => void;
  readonly children: ReactNode;
}

/**
 * A modal dialog, open for as long as it is mounted.
 *
 * @returns The dialog element, which opens itself once mounted.
 */
export function Dialog({ title, onClose, children }: Readonly<DialogProps>) {
  const titleId = useId();
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    // Guarded, because Strict Mode runs the effect twice and a second
    // `showModal()` on an open dialog throws.
    if (dialog.current?.open === false) {
      dialog.current.showModal();
      // Mere asks for the first field to take focus. React drops `autofocus`,
      // so it is focused here; with no field, `showModal()` has already focused
      // the first control, which is Close - the least destructive one.
      dialog.current
        .querySelector<HTMLElement>(
          ".mere-dialog-body :is(input, select, textarea)",
        )
        ?.focus();
    }
  }, []);

  return (
    <dialog
      ref={dialog}
      className="mere-dialog"
      aria-labelledby={titleId}
      onClose={onClose}
    >
      <div className="mere-dialog-header">
        <h2 className="mere-dialog-title" id={titleId}>
          {title}
        </h2>
        <button
          type="button"
          className="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"
          aria-label="Close"
          onClick={() => {
            dialog.current?.close();
          }}
        >
          <XIcon className="mere-icon" />
        </button>
      </div>
      <div className="mere-dialog-body">{children}</div>
    </dialog>
  );
}
