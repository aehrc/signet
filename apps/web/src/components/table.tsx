/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The console's one table.
 *
 * Every list in the console is the same shape - columns, rows, a placeholder when
 * empty - and writing that out per page would be several copies of the same
 * markup. Columns are described as data so a page says what it wants to show
 * rather than how a cell is marked up.
 *
 * It is Mere's table at every width. On a phone it scrolls sideways inside its
 * wrap, which is a named, focusable region so the keyboard can scroll it too. The
 * first column names the row, so it is the row's header cell.
 *
 * Author: John Grimes
 */

import type { BadgeTone } from "../formatting/status.js";
import type { ReactNode } from "react";

/** One column of a {@link DataTable}. */
export interface Column<Row> {
  /** Stable key, also used as the React key for the cell. */
  readonly key: string;
  /** The column heading. */
  readonly header: ReactNode;
  /** Renders the cell. Given the whole row, so a cell may combine fields. */
  readonly cell: (row: Row) => ReactNode;
}

interface DataTableProps<Row> {
  /** Names the scrolling region, for a screen reader and the keyboard. */
  readonly label: string;
  readonly columns: readonly Column<Row>[];
  readonly rows: readonly Row[];
  /** Distinguishes rows for React, and for the `key` on each `<tr>`. */
  readonly rowKey: (row: Row) => string;
  /** Shown instead of the table when there are no rows. */
  readonly empty: ReactNode;
  /** Marks a row that is disabled, retired or revoked, which mutes it. */
  readonly inactive?: (row: Row) => boolean;
}

/**
 * A list of rows, or the empty state when there are none.
 *
 * @returns A Mere table in its scrolling wrap, or the empty state.
 */
export function DataTable<Row>({
  label,
  columns,
  rows,
  rowKey,
  empty,
  inactive,
}: Readonly<DataTableProps<Row>>) {
  if (rows.length === 0) {
    return <>{empty}</>;
  }

  return (
    // A scrolling region has to be reachable from the keyboard, so the wrap is
    // focusable, and it is named so a screen reader says what it is.
    <div
      className="mere-table-wrap"
      // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- Mere's table contract
      tabIndex={0}
      role="region"
      aria-label={label}
    >
      <table className="mere-table">
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} scope="col">
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              className={
                inactive?.(row) === true ? "signet-row-inactive" : undefined
              }
            >
              {columns.map((column, index) =>
                index === 0 ? (
                  <th key={column.key} scope="row">
                    {column.cell(row)}
                  </th>
                ) : (
                  <td key={column.key}>{column.cell(row)}</td>
                ),
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Mere's badge class for each tone, so no page picks one by hand. */
const TONE_CLASSES: Readonly<Record<BadgeTone, string>> = {
  neutral: "mere-badge",
  success: "mere-badge mere-badge-success",
  warning: "mere-badge mere-badge-warning",
  error: "mere-badge mere-badge-danger",
  info: "mere-badge mere-badge-info",
};

/**
 * A short status word, coloured by tone. The word carries the meaning; the colour
 * only repeats it.
 *
 * @returns A Mere badge.
 */
export function StatusBadge({
  children,
  tone = "neutral",
}: Readonly<{ readonly children: ReactNode; readonly tone?: BadgeTone }>) {
  return <span className={TONE_CLASSES[tone]}>{children}</span>;
}

/**
 * A list of short code values - scopes, grant types - wrapped rather than
 * truncated.
 *
 * Only for values that are code, which a reader would type verbatim into a
 * request or a policy. Names, URLs and identifiers are text and are not shown as
 * chips.
 *
 * Each chip may break between any two characters, because a value such as a
 * SMART scope has no space in it: a chip that could only break at a space would
 * be one word as wide as the value, and would widen the page on its own.
 *
 * @returns The values as code in a wrapping row, or "none".
 */
export function Chips({
  values,
}: Readonly<{ readonly values: readonly string[] }>) {
  if (values.length === 0) {
    return <span className="signet-muted">none</span>;
  }
  return (
    <span className="signet-chips">
      {values.map((value) => (
        <code key={value} className="signet-chip">
          {value}
        </code>
      ))}
    </span>
  );
}
