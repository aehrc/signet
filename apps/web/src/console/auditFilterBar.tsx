/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit browser's filters, as a Mere toolbar above the table.
 *
 * One row of compact controls with no visible labels. Each is named with
 * `aria-label`, and each says what it filters without one: the selects through
 * their first option ("All endpoints", "Any actor"), the actions input through its
 * placeholder, and the since date through the date picker. Visible labels and hints
 * of differing lengths are what pushed the controls to different heights.
 *
 * Author: John Grimes
 */

import { isAuditFilterActive } from "../forms/auditFilter.js";

import type { AuditFilter } from "../forms/auditFilter.js";
import type { Ref } from "react";

/** The kinds of actor the audit trail records, in the order they are offered. */
const ACTOR_TYPES: readonly {
  readonly value: string;
  readonly label: string;
}[] = [
  { value: "", label: "Any actor" },
  { value: "admin-user", label: "Administrator" },
  { value: "api-token", label: "Personal access token" },
  { value: "end-user", label: "End user" },
  { value: "client", label: "Client" },
  { value: "system", label: "System" },
];

interface AuditFilterBarProps {
  readonly filter: AuditFilter;
  /** The tenant's endpoints, offered after "All endpoints". */
  readonly endpoints: readonly {
    readonly slug: string;
    readonly name: string;
  }[];
  /** Receives the whole filter with one control's value changed. */
  readonly onChange: (filter: AuditFilter) => void;
  /** Called by "Clear filters", which is shown only while a filter is set. */
  readonly onClear: () => void;
  /** The first control, so that focus has somewhere to go when the filters are cleared. */
  readonly firstControl?: Ref<HTMLSelectElement>;
}

/**
 * The audit filters.
 *
 * @returns A Mere toolbar of four filters, and a clear action while one is set.
 */
export function AuditFilterBar({
  filter,
  endpoints,
  onChange,
  onClear,
  firstControl,
}: Readonly<AuditFilterBarProps>) {
  return (
    <div
      className="mere-toolbar"
      role="search"
      aria-label="Filter audit events"
    >
      <select
        ref={firstControl}
        className="mere-select"
        aria-label="Endpoint"
        value={filter.endpointSlug}
        onChange={(event) => {
          onChange({ ...filter, endpointSlug: event.target.value });
        }}
      >
        <option value="">All endpoints</option>
        {endpoints.map((endpoint) => (
          <option key={endpoint.slug} value={endpoint.slug}>
            {endpoint.name}
          </option>
        ))}
      </select>
      <select
        className="mere-select"
        aria-label="Actor"
        value={filter.actorType}
        onChange={(event) => {
          onChange({ ...filter, actorType: event.target.value });
        }}
      >
        {ACTOR_TYPES.map((actor) => (
          <option key={actor.value} value={actor.value}>
            {actor.label}
          </option>
        ))}
      </select>
      <input
        className="mere-input"
        type="text"
        aria-label="Actions"
        placeholder="Actions, for example token.denied"
        size={32}
        value={filter.actions}
        onChange={(event) => {
          onChange({ ...filter, actions: event.target.value });
        }}
      />
      <input
        className="mere-input"
        type="date"
        aria-label="Since"
        max="9999-12-31"
        value={filter.since}
        onChange={(event) => {
          onChange({ ...filter, since: event.target.value });
        }}
      />
      {isAuditFilterActive(filter) ? (
        <div className="mere-toolbar-end">
          <button
            type="button"
            className="mere-btn mere-btn-quiet"
            onClick={onClear}
          >
            Clear filters
          </button>
        </div>
      ) : null}
    </div>
  );
}
