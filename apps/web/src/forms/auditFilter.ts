/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit browser's filter, and the query it becomes.
 *
 * The filter holds exactly what the toolbar's controls show, as strings, so that
 * clearing it is replacing it with `NO_AUDIT_FILTER` and nothing the operator can
 * see is left behind. Turning it into the API's query is where the text is
 * interpreted.
 *
 * Author: John Grimes
 */

import { parseList } from "./lists.js";

import type { AuditQuery } from "../api/paths.js";

/** The audit filters as the toolbar holds them. Empty means "not filtered". */
export interface AuditFilter {
  /** The endpoint's slug. */
  readonly endpointSlug: string;
  /** The kind of actor, such as `end-user`. */
  readonly actorType: string;
  /** Dotted action names, comma-separated, as typed. */
  readonly actions: string;
  /** A calendar date, `YYYY-MM-DD`, as a date input gives it. */
  readonly since: string;
}

/** The filter that lets every event through. */
export const NO_AUDIT_FILTER: AuditFilter = {
  endpointSlug: "",
  actorType: "",
  actions: "",
  since: "",
};

/**
 * Builds the API query a filter asks for, leaving out what is not set.
 *
 * The since date is read as midnight at the start of that day in the browser's
 * time zone. `new Date("2026-08-01")` would read it as UTC midnight, which in
 * Brisbane is ten in the morning and silently drops the events before it. A date
 * and time without an offset is local time, so the time is added before parsing.
 * A date that does not parse, such as a five-digit year, filters nothing rather
 * than throwing during render.
 *
 * @param filter - The filter, as the toolbar holds it.
 * @returns The filtering part of the audit query; paging is the caller's.
 * @example
 * auditFilterQuery({ ...NO_AUDIT_FILTER, actions: "token.denied, authorize.denied" });
 * // { action: ["token.denied", "authorize.denied"] }
 */
export function auditFilterQuery(
  filter: AuditFilter,
): Pick<AuditQuery, "endpointSlug" | "actorType" | "action" | "from"> {
  const action = parseList(filter.actions);
  const since = new Date(`${filter.since}T00:00`);
  return {
    ...(filter.endpointSlug === ""
      ? {}
      : { endpointSlug: filter.endpointSlug }),
    ...(filter.actorType === "" ? {} : { actorType: filter.actorType }),
    ...(action.length === 0 ? {} : { action }),
    ...(Number.isNaN(since.getTime()) ? {} : { from: since.toISOString() }),
  };
}

/**
 * Whether any of the toolbar's controls holds something.
 *
 * Judged on what the controls show rather than on the query, so that the clear
 * action is offered for anything the operator can see, stray spaces included.
 *
 * @param filter - The filter, as the toolbar holds it.
 * @returns True when there is something to clear.
 */
export function isAuditFilterActive(filter: AuditFilter): boolean {
  return Object.values(filter).some((value) => value !== "");
}
