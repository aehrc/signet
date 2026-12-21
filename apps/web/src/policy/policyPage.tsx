/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The policy editor.
 *
 * One document, two modes, one simulator. The document lives in this component's state
 * and is the source of truth; the builder edits it structurally, the code view edits text
 * that parses back to it, and switching between them is therefore lossless by
 * construction rather than by a conversion step.
 *
 * Saving creates a new version rather than editing one. That is what makes a rollback a
 * publish - republish the version before the mistake - and it is why the save panel shows
 * a diff against what is currently live: publishing changes what every token from this
 * endpoint carries, and a confirmation dialogue that said "are you sure?" would be
 * asking about something the operator cannot see.
 *
 * The editor and the simulator share a row where the page is wide enough for both, and
 * stack where it is not, so on any width the simulator follows the rules it answers for.
 * Saving, the presets and the history come after that pair, at the full width of the
 * page. Nothing is dropped on a narrow screen - every control a wide one offers is in
 * the single column too.
 *
 * Author: John Grimes
 */

import { TriangleAlertIcon } from "lucide-react";
import { useState } from "react";

import { CodeEditor } from "./codeEditor.js";
import { formatPolicy, parsePolicy, policiesDiffer } from "./document.js";
import { PolicyDiff } from "./policyDiff.js";
import { RuleBuilder } from "./ruleBuilder.js";
import { withRuleIds } from "./rules.js";
import { SimulatePanel } from "./simulatePanel.js";
import { describeError } from "../api/errors.js";
import {
  useCreatePolicy,
  usePolicies,
  usePresets,
  usePublishPolicy,
} from "../api/queries.js";
import { SubmitButton, TextField } from "../components/fields.js";
import {
  ErrorAlert,
  InfoAlert,
  Loading,
  PageHeader,
  Panel,
} from "../components/layout.js";
import { tabIds } from "../components/tabIds.js";
import { DataTable, StatusBadge } from "../components/table.js";
import { TabList } from "../components/tabs.js";
import { roleAllows, useEndpointContext } from "../console/useConsole.js";
import { presetsFor } from "../formatting/endpointKind.js";
import { formatInstant } from "../formatting/values.js";

import type { DocumentIssue } from "./document.js";
import type { PolicyView } from "../api/types.js";
import type { Column } from "../components/table.js";
import type { EndpointKind, PolicyDocument } from "@signet/core";

/** Which mode the editor is in. */
type Mode = "builder" | "code";

/** The modes, in the order their tabs are shown. */
const MODES: readonly { readonly id: Mode; readonly label: string }[] = [
  { id: "builder", label: "Builder" },
  { id: "code", label: "Code" },
];

/** Distinguishes the mode tabs' ids from any other on the page. */
const MODE_TABS = "policy-mode";

/** The policy editor page. */
export function PolicyPage() {
  const { tenant, endpointSlug, endpoint, role } = useEndpointContext();
  const versions = usePolicies(tenant, endpointSlug);

  if (versions.isPending) {
    return <Loading label="Loading the policy…" />;
  }
  if (versions.isError) {
    return <ErrorAlert message={describeError(versions.error)} />;
  }

  const published = versions.data?.find((version) => version.published);
  const starting = published ?? versions.data?.[0];

  return (
    <PolicyEditor
      // Remounted when the live version changes, so a save resets the editor to what
      // is now published rather than leaving the previous edit in place.
      key={`${String(starting?.version ?? 0)}-${String(published?.version ?? 0)}`}
      tenant={tenant}
      endpointSlug={endpointSlug}
      kind={endpoint.kind}
      versions={versions.data ?? []}
      starting={starting}
      mayEdit={roleAllows(role, "admin")}
    />
  );
}

interface PolicyEditorProps {
  readonly tenant: string;
  readonly endpointSlug: string;
  /** The endpoint's kind, which decides how the document is validated and built. */
  readonly kind: EndpointKind;
  readonly versions: readonly PolicyView[];
  readonly starting: PolicyView | undefined;
  readonly mayEdit: boolean;
}

/** The editor proper, once a starting version is known. */
function PolicyEditor({
  tenant,
  endpointSlug,
  kind,
  versions,
  starting,
  mayEdit,
}: Readonly<PolicyEditorProps>) {
  const create = useCreatePolicy(tenant, endpointSlug);
  const publish = usePublishPolicy(tenant, endpointSlug);
  const presets = usePresets();
  const offered =
    presets.data === undefined ? undefined : presetsFor(kind, presets.data);

  const loaded = startingDocument(starting, kind);
  const [mode, setMode] = useState<Mode>("builder");
  const [document, setDocument] = useState<PolicyDocument | undefined>(loaded);
  const [text, setText] = useState(
    loaded === undefined ? "" : formatPolicy(loaded),
  );
  const [issues, setIssues] = useState<readonly DocumentIssue[]>([]);
  const [note, setNote] = useState("");

  const changed =
    document !== undefined &&
    loaded !== undefined &&
    policiesDiffer(loaded, document);

  /** Applies a structural edit from the builder, keeping the text in step. */
  const applyDocument = (next: PolicyDocument) => {
    setDocument(next);
    setText(formatPolicy(next));
    setIssues([]);
  };

  /** Applies a textual edit, keeping the document in step when it parses. */
  const applyText = (next: string) => {
    setText(next);
    const parsed = parsePolicy(next, kind);
    if (parsed.ok) {
      setDocument(parsed.document);
      setIssues([]);
    } else {
      // The document is left as it was, so the simulator and the builder keep
      // showing the last good state rather than emptying while a rule is typed.
      setDocument(undefined);
      setIssues(parsed.issues);
    }
  };

  // What the selected mode shows: the document as text, or the builder.
  const selectedView =
    mode === "code" ? (
      <Panel
        title="Document"
        description="The policy as JSON - the form it takes in the database and over the API. Problems are listed beneath and do not stop you typing."
      >
        <CodeEditor
          value={text}
          onChange={applyText}
          issues={issues}
          disabled={!mayEdit}
        />
      </Panel>
    ) : (
      <BuilderPane
        document={document}
        kind={kind}
        onChange={applyDocument}
        disabled={!mayEdit}
      />
    );

  return (
    <>
      <PageHeader
        title="Policy"
        description="What this endpoint grants, and what its tokens carry. Versions are immutable: editing creates a new one, and publishing points the endpoint at it."
        actions={
          <>
            <DraftStatus changed={changed} issueCount={issues.length} />
            <TabList
              label="Editor mode"
              idPrefix={MODE_TABS}
              tabs={MODES}
              selected={mode}
              onSelect={setMode}
            />
          </>
        }
      />

      {starting === undefined ? (
        <InfoAlert>
          This endpoint has no policy version. Until one is published it cannot
          issue a token: the token endpoint refuses rather than inventing a
          permissive default.
        </InfoAlert>
      ) : null}

      <div className="signet-policy-workspace">
        <div className="signet-policy-editor">
          {/* Only the selected mode is rendered: the other panel is kept, empty
              and hidden, so the tab that controls it still names an element. */}
          {MODES.map(({ id }) => {
            const ids = tabIds(MODE_TABS, id);
            return id === mode ? (
              <div
                key={id}
                role="tabpanel"
                id={ids.panel}
                aria-labelledby={ids.tab}
                tabIndex={0}
                className="mere-stack"
              >
                {selectedView}
              </div>
            ) : (
              <div
                key={id}
                role="tabpanel"
                id={ids.panel}
                aria-labelledby={ids.tab}
                tabIndex={0}
                hidden
              />
            );
          })}
        </div>

        <div className="signet-policy-simulator">
          <SimulatePanel
            tenant={tenant}
            endpointSlug={endpointSlug}
            kind={kind}
            document={document}
          />
        </div>
      </div>

      {mayEdit ? (
        <Panel
          id="save-panel"
          title="Save"
          description="Creates a new version. Publishing it makes it the one every token is issued under."
        >
          {changed && document !== undefined && starting !== undefined ? (
            <PolicyDiff
              before={formatPolicy(
                startingDocument(starting, kind) ?? document,
              )}
              after={formatPolicy(document)}
            />
          ) : (
            <p className="signet-muted">
              {issues.length > 0
                ? "Fix the problems above before saving."
                : "No changes yet."}
            </p>
          )}

          <form
            className="mere-form"
            onSubmit={(event) => {
              event.preventDefault();
              if (document === undefined) {
                return;
              }
              create.mutate({
                document,
                publish: true,
                ...(note.trim().length === 0 ? {} : { note: note.trim() }),
              });
            }}
          >
            <TextField
              label="What changed"
              value={note}
              onChange={setNote}
              hint="Shown beside the version in the history. The code view has no comments, so this is the record of why."
            />
            {create.isError ? (
              <ErrorAlert message={describeError(create.error)} />
            ) : null}
            <div className="mere-row">
              <SubmitButton
                pending={create.isPending}
                disabled={!changed || document === undefined}
              >
                Save and publish
              </SubmitButton>
            </div>
          </form>
        </Panel>
      ) : null}

      {mayEdit && offered !== undefined ? (
        <Panel
          title="Start from a preset"
          description="Replaces the document in the editor. Nothing is saved until you publish."
        >
          <ul className="signet-plain-list">
            {offered.map((preset) => (
              <li key={preset.id} className="signet-preset">
                <div className="signet-preset-text">
                  <p className="signet-subhead">{preset.name}</p>
                  <p className="signet-muted">{preset.description}</p>
                  {preset.references.length > 0 ? (
                    <p className="signet-muted">
                      {/* The citation, because a preset asserts what another
                          system does with a token and this is how an operator
                          checks that claim. */}
                      Contract:{" "}
                      {preset.references.map((reference, index) => (
                        <span key={reference.url}>
                          {index === 0 ? null : ", "}
                          <a
                            href={reference.url}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {reference.label}
                          </a>
                        </span>
                      ))}
                    </p>
                  ) : null}
                </div>
                <button
                  type="button"
                  className="mere-btn"
                  onClick={() => {
                    // Loading over unsaved work discards it, and nothing can
                    // bring it back - so that is asked, not assumed.
                    if (
                      (changed || issues.length > 0) &&
                      !globalThis.confirm(
                        `Load the ${preset.name} preset? Your unsaved edits are replaced and cannot be recovered.`,
                      )
                    ) {
                      return;
                    }
                    const parsed = parsePolicy(
                      JSON.stringify(preset.policy),
                      kind,
                    );
                    if (parsed.ok) {
                      applyDocument(withRuleIds(parsed.document));
                    }
                  }}
                >
                  Load
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}

      <VersionHistory
        versions={versions}
        mayEdit={mayEdit}
        publishing={publish.isPending}
        onPublish={(version) => {
          publish.mutate(version);
        }}
        error={publish.error}
      />
    </>
  );
}

/**
 * What state the draft is in, kept in the header so it is never scrolled away.
 *
 * Nothing is shown while the editor matches the published version: the badge
 * appearing is the signal, and a permanent "saved" would bury it.
 */
function DraftStatus({
  changed,
  issueCount,
}: Readonly<{ readonly changed: boolean; readonly issueCount: number }>) {
  if (issueCount > 0) {
    return (
      <span className="mere-badge mere-badge-danger">Draft has problems</span>
    );
  }
  if (changed) {
    return (
      // A link rather than a badge, because it is also the way back to the save
      // panel from anywhere on a page that is many panels long on a phone.
      <a href="#save-panel" className="mere-btn" title="Go to the save panel">
        <TriangleAlertIcon className="mere-icon signet-warning" />
        Unsaved changes
      </a>
    );
  }
  return null;
}

/**
 * The builder, or an explanation of why it cannot be shown.
 *
 * Separated from the page so the "does the document parse?" decision is a component
 * boundary rather than a branch inside the layout.
 */
function BuilderPane({
  document,
  kind,
  onChange,
  disabled,
}: Readonly<{
  readonly document: PolicyDocument | undefined;
  readonly kind: EndpointKind;
  readonly onChange: (document: PolicyDocument) => void;
  readonly disabled: boolean;
}>) {
  if (document === undefined) {
    return (
      <Panel title="Rules">
        <ErrorAlert message="The document does not parse, so the builder cannot show it">
          <p>Switch to the code view to fix it. Nothing has been changed.</p>
        </ErrorAlert>
      </Panel>
    );
  }
  return (
    <RuleBuilder
      document={document}
      kind={kind}
      onChange={onChange}
      disabled={disabled}
    />
  );
}

/** Reads a stored version's document, giving every rule an identifier. */
function startingDocument(
  version: PolicyView | undefined,
  kind: EndpointKind,
): PolicyDocument | undefined {
  if (version === undefined) {
    return undefined;
  }
  const parsed = parsePolicy(JSON.stringify(version.document), kind);
  return parsed.ok ? withRuleIds(parsed.document) : undefined;
}

interface VersionHistoryProps {
  readonly versions: readonly PolicyView[];
  readonly mayEdit: boolean;
  readonly publishing: boolean;
  readonly onPublish: (version: number) => void;
  readonly error: unknown;
}

/** Every version, with the published one marked and the others publishable. */
function VersionHistory({
  versions,
  mayEdit,
  publishing,
  onPublish,
  error,
}: Readonly<VersionHistoryProps>) {
  const columns: readonly Column<PolicyView>[] = [
    {
      key: "version",
      header: "Version",
      cell: (version) => (
        <span className="mere-row">
          <span className="signet-mono">{version.version}</span>
          {version.published ? (
            <StatusBadge tone="success">published</StatusBadge>
          ) : null}
        </span>
      ),
    },
    {
      key: "note",
      header: "What changed",
      cell: (version) => (
        <>
          <div>
            {version.note ?? <span className="signet-muted">no note</span>}
          </div>
          <div className="mere-hint">{formatInstant(version.createdAt)}</div>
        </>
      ),
    },
    {
      key: "actions",
      header: <span className="mere-visually-hidden">Actions</span>,
      cell: (version) =>
        mayEdit && !version.published ? (
          <button
            type="button"
            className="mere-btn mere-btn-sm"
            disabled={publishing}
            onClick={() => {
              if (
                globalThis.confirm(
                  `Publish version ${String(version.version)}? Every token issued from now on uses it.`,
                )
              ) {
                onPublish(version.version);
              }
            }}
          >
            Publish
          </button>
        ) : null,
    },
  ];

  return (
    <Panel
      title="Versions"
      description="Immutable, so a rollback is a publish: republish the version before a mistake and nothing is edited."
    >
      {error === null ? null : <ErrorAlert message={describeError(error)} />}
      <DataTable
        label="Versions"
        columns={columns}
        rows={versions}
        rowKey={(version) => String(version.version)}
        empty={
          <p className="signet-muted">
            No versions yet. Saving creates the first.
          </p>
        }
      />
    </Panel>
  );
}
