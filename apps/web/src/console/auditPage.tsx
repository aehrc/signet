/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit browser.
 *
 * Reads one page at a time through the API's keyset cursor rather than an offset,
 * because `audit_events` only grows: paging by offset both costs more the further in
 * you go and shifts every subsequent page when a row is written between requests.
 * The cursor is opaque here, exactly as the API intends - the console holds it and
 * hands it back.
 *
 * The action filter is a free-text field rather than a select over every action.
 * There are around fifty, the names are stable and dotted (`token.issued`), and the
 * API refuses one it does not record - so typing is faster than hunting, and a
 * mistake is answered rather than silently matching nothing.
 *
 * Author: John Grimes
 */

import { useRef, useState } from "react";

import { AuditFilterBar } from "./auditFilterBar.js";
import { useConsoleContext } from "./useConsole.js";
import { describeError } from "../api/errors.js";
import { useAudit, useEndpoints } from "../api/queries.js";
import {
  EmptyState,
  ErrorAlert,
  Loading,
  PageHeader,
} from "../components/layout.js";
import { DataTable } from "../components/table.js";
import { formatInstant, formatSince, truncate } from "../formatting/values.js";
import {
  auditFilterQuery,
  isAuditFilterActive,
  NO_AUDIT_FILTER,
} from "../forms/auditFilter.js";

import type { AuditQuery } from "../api/paths.js";
import type { AuditEventView } from "../api/types.js";
import type { Column } from "../components/table.js";
import type { AuditFilter } from "../forms/auditFilter.js";

/** How many events a page holds. */
const PAGE_SIZE = 50;

/** The audit browser. */
export function AuditPage() {
  const { tenant } = useConsoleContext();
  const endpoints = useEndpoints(tenant);

  const [filter, setFilter] = useState<AuditFilter>(NO_AUDIT_FILTER);
  const firstFilter = useRef<HTMLSelectElement>(null);
  // Every page visited, so paging back is instant and does not need a second
  // cursor direction from the API.
  const [cursors, setCursors] = useState<readonly (string | undefined)[]>([
    undefined,
  ]);
  const [pageIndex, setPageIndex] = useState(0);

  const query: AuditQuery = {
    limit: PAGE_SIZE,
    ...auditFilterQuery(filter),
    ...(cursors[pageIndex] === undefined ? {} : { cursor: cursors[pageIndex] }),
  };

  const page = useAudit(tenant, query);
  const now = new Date();
  const filtered = isAuditFilterActive(filter);

  /** Resets paging whenever a filter changes: page three of a new filter is not page three. */
  const changeFilter = (next: AuditFilter) => {
    setFilter(next);
    setCursors([undefined]);
    setPageIndex(0);
  };

  /**
   * Clears every filter. Both clear buttons disappear once there is nothing to
   * clear, so focus moves to the first filter rather than being dropped on the body.
   */
  const clearFilters = () => {
    changeFilter(NO_AUDIT_FILTER);
    firstFilter.current?.focus();
  };

  const columns: readonly Column<AuditEventView>[] = [
    {
      key: "at",
      header: "When",
      cell: (event) => (
        <span title={formatInstant(event.at)}>
          {formatSince(event.at, now)}
        </span>
      ),
    },
    {
      key: "action",
      header: "Action",
      cell: (event) => (
        <AuditAction action={event.action} description={event.description} />
      ),
    },
    {
      key: "actor",
      header: "Actor",
      cell: (event) => (
        <div className="signet-cell">
          <span>{event.actorType}</span>
          {event.actorId === null ? null : (
            <span>
              {truncate(
                typeof event.detail["actorDisplayName"] === "string"
                  ? event.detail["actorDisplayName"]
                  : event.actorId,
                28,
              )}
            </span>
          )}
        </div>
      ),
    },
    {
      key: "target",
      header: "Target",
      cell: (event) =>
        event.targetType === null ? (
          <span className="signet-muted">-</span>
        ) : (
          <div className="signet-cell">
            <span>{event.targetType}</span>
            {event.targetId === null ? null : (
              <span>{truncate(event.targetId, 24)}</span>
            )}
          </div>
        ),
    },
    {
      key: "detail",
      header: "Detail",
      cell: (event) => <AuditDetail event={event} />,
    },
  ];

  return (
    <>
      <PageHeader
        title="Audit"
        description="Every authorization decision and every configuration change, append-only. Nothing in Signet updates or deletes an event."
      />

      <AuditFilterBar
        filter={filter}
        endpoints={endpoints.data ?? []}
        onChange={changeFilter}
        onClear={clearFilters}
        firstControl={firstFilter}
      />

      {page.isPending ? <Loading /> : null}
      {page.isError ? <ErrorAlert message={describeError(page.error)} /> : null}
      {page.data === undefined ? null : (
        <>
          <DataTable
            label="Audit events"
            columns={columns}
            rows={page.data.events}
            rowKey={(event) => event.id}
            empty={
              filtered ? (
                <EmptyState
                  title="No events match"
                  description="Nothing recorded matches these filters."
                  action={
                    <button
                      type="button"
                      className="mere-btn"
                      onClick={clearFilters}
                    >
                      Clear filters
                    </button>
                  }
                />
              ) : (
                <EmptyState
                  title="No events yet"
                  description="Authorization decisions and configuration changes appear here as they happen."
                />
              )
            }
          />

          <nav className="mere-pagination" aria-label="Pagination">
            <p className="mere-hint">Page {String(pageIndex + 1)}</p>
            <div className="mere-row">
              <button
                type="button"
                className="mere-btn mere-btn-sm"
                disabled={pageIndex === 0}
                onClick={() => {
                  setPageIndex((index) => Math.max(0, index - 1));
                }}
              >
                Previous
              </button>
              <button
                type="button"
                className="mere-btn mere-btn-sm"
                disabled={page.data.nextCursor === null}
                onClick={() => {
                  const next = page.data.nextCursor;
                  if (next === null) {
                    return;
                  }
                  setCursors((visited) =>
                    visited.length === pageIndex + 1
                      ? [...visited, next]
                      : visited,
                  );
                  setPageIndex((index) => index + 1);
                }}
              >
                Next
              </button>
            </div>
          </nav>
        </>
      )}
    </>
  );
}

/**
 * An event's action: its description in the body text, which is what a reader
 * scans for, and the dotted name beneath it, which is what they type into the
 * Actions filter.
 *
 * @param props - The event's action and description.
 * @param props.action - The dotted action name, such as `token.issued`.
 * @param props.description - What the action means, or null for an action the
 *   server no longer records.
 * @returns The Action cell's content.
 */
export function AuditAction({
  action,
  description,
}: Readonly<{ action: string; description: string | null }>) {
  return (
    <div className="signet-cell">
      {description === null ? null : <span>{description}</span>}
      <code className="signet-audit-action">{action}</code>
    </div>
  );
}

/**
 * An event's detail blob, rendered compactly.
 *
 * The keys the recorder adds for readability - the actor's display name, the
 * endpoint's slug - are dropped, because the surrounding columns already carry them
 * and repeating them fills the cell with what the reader can already see.
 */
function AuditDetail({ event }: Readonly<{ readonly event: AuditEventView }>) {
  const hidden = new Set(["actorDisplayName", "actorId", "endpointSlug"]);
  const entries = Object.entries(event.detail).filter(
    ([key]) => !hidden.has(key),
  );

  if (entries.length === 0) {
    return <span className="signet-muted">-</span>;
  }

  return (
    <div className="signet-cell">
      {entries.map(([key, value]) => (
        <span key={key}>
          <span className="signet-muted">{key}</span>{" "}
          {truncate(
            typeof value === "string" ? value : JSON.stringify(value),
            36,
          )}
        </span>
      ))}
    </div>
  );
}
