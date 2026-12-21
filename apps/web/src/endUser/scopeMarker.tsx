/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The marker in front of one scope in a consent or management list.
 *
 * A write is what a person granting access most needs to notice, so it gets a
 * warning-toned alert icon where a read gets a muted dot. The marker is decorative -
 * the scope's description carries the meaning in words - so it is hidden from
 * assistive technology.
 *
 * It never shrinks. In the flex row a scope is laid out as, the icon is the item a
 * browser squashes first when the description beside it has to wrap, and the
 * difference between the read marker and the write marker is exactly what a person
 * granting access needs to be able to see. Its box is one line of body text tall,
 * so the icon centres on the description's first line at either density.
 *
 * Author: John Grimes
 */

import { CircleSmallIcon, TriangleAlertIcon } from "lucide-react";

interface ScopeMarkerProps {
  /** True when the scope permits writing to the record. */
  readonly writes: boolean;
}

/**
 * The bullet in front of a scope: an alert for a write, a dot for a read.
 *
 * @returns The marker, hidden from assistive technology.
 */
export function ScopeMarker({ writes }: Readonly<ScopeMarkerProps>) {
  return (
    <span aria-hidden="true" className="signet-scope-marker">
      {writes ? (
        <TriangleAlertIcon className="mere-icon signet-scope-write" />
      ) : (
        <CircleSmallIcon className="mere-icon signet-scope-read" />
      )}
    </span>
  );
}
