/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The self-serve registration queue.
 *
 * A developer asks for a client from the portal at this endpoint's `/apps` page; an
 * administrator approves or rejects it here. Approving registers the client as asked
 * and returns its secret once, if it has one.
 *
 * The payload is shown verbatim, including the scopes that were requested, because
 * the decision being made is whether *this* is what the endpoint should hand out.
 * The request is retained after the decision, so what was asked for stays visible
 * beside what was granted.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { roleAllows, useEndpointContext } from "./useConsole.js";
import { describeError } from "../api/errors.js";
import { useClientRequests, useDecideClientRequest } from "../api/queries.js";
import { TextField } from "../components/fields.js";
import {
  DetailList,
  DetailRow,
  EmptyState,
  ErrorAlert,
  Loading,
  PageHeader,
  Panel,
  ShownOnce,
} from "../components/layout.js";
import { Chips, StatusBadge } from "../components/table.js";
import { toneForStatus } from "../formatting/status.js";
import { clientTypeLabel, formatInstant } from "../formatting/values.js";

import type { ClientRequestView } from "../api/types.js";

/** The registration request queue. */
export function RequestsPage() {
  const { tenant, endpointSlug, endpoint, role } = useEndpointContext();
  const requests = useClientRequests(tenant, endpointSlug);
  const decide = useDecideClientRequest(tenant, endpointSlug);
  const [note, setNote] = useState("");
  const [secret, setSecret] = useState<string | undefined>();

  const mayDecide = roleAllows(role, "admin");
  const pending = (requests.data ?? []).filter(
    (request) => request.status === "pending",
  );
  const decided = (requests.data ?? []).filter(
    (request) => request.status !== "pending",
  );

  return (
    <>
      <PageHeader
        title="Registration requests"
        description={
          <>
            Developers request a client from the portal at{" "}
            <a
              className="signet-mono"
              href={`${endpoint.issuer}/apps`}
              target="_blank"
              rel="noreferrer"
            >
              {endpoint.issuer}/apps
            </a>
            . Approving one registers it and reveals its secret once.
          </>
        }
      />

      {secret === undefined ? null : (
        <ShownOnce title="Client secret" value={secret} />
      )}

      {requests.isPending ? <Loading /> : null}
      {requests.isError ? (
        <ErrorAlert message={describeError(requests.error)} />
      ) : null}
      {decide.isError ? (
        <ErrorAlert message={describeError(decide.error)} />
      ) : null}

      {requests.data !== undefined && pending.length === 0 ? (
        <EmptyState
          title="Nothing waiting"
          description="Registration requests from the developer portal appear here for approval."
        />
      ) : null}

      {requests.data !== undefined && pending.length > 0 ? (
        <>
          {mayDecide ? (
            <Panel title="Decision note">
              <TextField
                label="Note"
                value={note}
                onChange={setNote}
                hint="Optional, recorded with the decision and shown in the audit trail. Useful for saying why a request was narrowed or refused."
              />
            </Panel>
          ) : null}

          {pending.map((request) => (
            <RequestCard
              key={request.id}
              request={request}
              mayDecide={mayDecide}
              pendingDecision={decide.isPending}
              onDecide={(approve) => {
                decide.mutate(
                  {
                    requestId: request.id,
                    approve,
                    ...(note.trim().length === 0
                      ? {}
                      : { decisionNote: note.trim() }),
                  },
                  {
                    onSuccess: (result) => {
                      setSecret(result.secret);
                      setNote("");
                    },
                  },
                );
              }}
            />
          ))}
        </>
      ) : null}

      {decided.length === 0 ? null : (
        <Panel
          title="Decided"
          description="Kept so that what was asked for stays visible beside what was granted."
        >
          <ul className="signet-decided">
            {decided.map((request) => (
              <li key={request.id} className="signet-decided-item">
                <StatusBadge tone={toneForStatus(request.status)}>
                  {request.status}
                </StatusBadge>
                <strong className="signet-decided-name">
                  {request.payload.name}
                </strong>
                <span className="mere-hint signet-decided-name">
                  {request.requestedByEmail}
                </span>
                <span className="mere-hint signet-decided-at">
                  {formatInstant(request.decidedAt)}
                </span>
                {/* The reviewer's note is a paragraph somebody has to read, so it
                    is body text on its own line rather than an annotation. */}
                {request.decisionNote === null ? null : (
                  <p className="signet-decided-note">{request.decisionNote}</p>
                )}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

interface RequestCardProps {
  readonly request: ClientRequestView;
  readonly mayDecide: boolean;
  readonly pendingDecision: boolean;
  readonly onDecide: (approve: boolean) => void;
}

/** One pending request, and the two decisions available. */
function RequestCard({
  request,
  mayDecide,
  pendingDecision,
  onDecide,
}: Readonly<RequestCardProps>) {
  return (
    <Panel
      title={request.payload.name}
      description={`Requested by ${request.requestedByEmail} on ${formatInstant(request.createdAt)}`}
      actions={
        mayDecide ? (
          <>
            <button
              type="button"
              className="mere-btn mere-btn-primary mere-btn-sm"
              disabled={pendingDecision}
              onClick={() => {
                onDecide(true);
              }}
            >
              Approve
            </button>
            <button
              type="button"
              className="mere-btn mere-btn-danger mere-btn-sm"
              disabled={pendingDecision}
              onClick={() => {
                onDecide(false);
              }}
            >
              Reject
            </button>
          </>
        ) : undefined
      }
    >
      {/* Every value here is a developer's own text, and the schema behind the
          portal admits a 320-character contact address, a 2048-character launch
          URI and a 2000-character note - none of which has a space in it to break
          at. Mere's key-value list lets its values break anywhere, which is what
          keeps them inside the page. See the header comment in
          `../components/layout.tsx`. */}
      <DetailList>
        <DetailRow label="Authentication">
          {clientTypeLabel(request.payload.clientType)}
        </DetailRow>
        <DetailRow label="Contact">{request.payload.contactEmail}</DetailRow>
        <DetailRow label="Redirect URIs">
          <Chips values={request.payload.redirectUris} />
        </DetailRow>
        <DetailRow label="Requested scopes">
          <Chips values={request.payload.requestedScopes} />
        </DetailRow>
        {request.payload.launchUri === undefined ? null : (
          <DetailRow label="Launch URI">
            {/* Breaks between any two characters: a URL in the code face fills
                the line better that way than breaking only where a word will
                not fit. */}
            <code className="signet-chip">{request.payload.launchUri}</code>
          </DetailRow>
        )}
        {request.payload.note === undefined ? null : (
          <DetailRow label="What they said it is for">
            {request.payload.note}
          </DetailRow>
        )}
      </DetailList>
    </Panel>
  );
}
