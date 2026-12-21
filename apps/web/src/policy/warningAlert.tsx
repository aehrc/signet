/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A caveat about what the editor can do with the document as it stands.
 *
 * The policy screens have three: a rule the builder cannot represent, a document
 * with nothing valid to simulate, and a simulation result older than the draft.
 * None is a failure of anything the operator did, so none interrupts.
 *
 * Author: John Grimes
 */

import { TriangleAlertIcon } from "lucide-react";

import type { ReactNode } from "react";

/**
 * A Mere warning alert, announced politely.
 *
 * @returns A warning alert with its icon.
 */
export function WarningAlert({
  children,
}: Readonly<{ readonly children: ReactNode }>) {
  return (
    <div className="mere-alert mere-alert-warning" role="status">
      <TriangleAlertIcon className="mere-icon" />
      <div className="mere-alert-body">{children}</div>
    </div>
  );
}
