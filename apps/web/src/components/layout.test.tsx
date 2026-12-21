/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The layout pieces, asserted from server-rendered markup against the Mere
 * component contracts they implement.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import {
  CopyableValue,
  DetailList,
  DetailRow,
  EmptyState,
  ErrorAlert,
  InfoAlert,
  Loading,
  PageHeader,
  Panel,
  ShownOnce,
} from "./layout.js";

describe("PageHeader", () => {
  const markup = renderToStaticMarkup(
    <PageHeader
      title="Clients"
      description="Apps allowed to ask this endpoint for a token."
      actions={<button type="button">New client</button>}
    />,
  );

  it("is a Mere page header holding the page's only h1", () => {
    expect(markup).toContain('class="mere-page-header"');
    expect(markup).toContain("<h1>Clients</h1>");
  });

  it("writes the description as body-size prose", () => {
    expect(markup).toContain(
      '<p class="signet-lede">Apps allowed to ask this endpoint for a token.</p>',
    );
  });

  it("puts the actions in a wrapping row at the end", () => {
    expect(markup).toContain(
      '<div class="mere-row"><button type="button">New client</button></div>',
    );
  });

  it("lets a long title break rather than widen the page", () => {
    // An issuer or a tenant name can be one word with nothing to break at.
    expect(markup).toContain('class="signet-heading"');
  });

  it("renders no action row when there are no actions", () => {
    expect(renderToStaticMarkup(<PageHeader title="Audit" />)).not.toContain(
      "mere-row",
    );
  });
});

describe("Panel", () => {
  const markup = renderToStaticMarkup(
    <Panel
      id="secrets"
      title="Secrets"
      description="Rotate to replace the current secret."
      actions={<button type="button">Rotate</button>}
    >
      <p>body</p>
    </Panel>,
  );

  it("is a Mere panel section named by its title", () => {
    const titleId = /<h2 class="mere-panel-title" id="([^"]+)"/.exec(
      markup,
    )?.[1];
    expect(titleId).toBeDefined();
    expect(markup).toContain(
      `<section id="secrets" class="mere-panel" aria-labelledby="${titleId ?? ""}">`,
    );
  });

  it("puts the title, description and actions in the panel header", () => {
    expect(markup).toContain('class="mere-panel-header"');
    expect(markup).toContain(
      '<p class="signet-lede">Rotate to replace the current secret.</p>',
    );
    expect(markup).toContain(
      '<div class="mere-row"><button type="button">Rotate</button></div>',
    );
  });

  it("puts its children in the panel body", () => {
    expect(markup).toContain('<div class="mere-panel-body"><p>body</p></div>');
  });

  it("has no header and no name when it has no title or actions", () => {
    const bare = renderToStaticMarkup(
      <Panel>
        <p>body</p>
      </Panel>,
    );
    expect(bare).not.toContain("mere-panel-header");
    expect(bare).not.toContain("aria-labelledby");
  });
});

describe("EmptyState", () => {
  const markup = renderToStaticMarkup(
    <EmptyState
      title="No clients yet"
      description="Register an app to let it ask for a token."
      action={<button type="button">New client</button>}
    />,
  );

  it("is a Mere empty state with a title, an explanation and an action", () => {
    expect(markup).toContain('class="mere-empty"');
    expect(markup).toContain(
      '<h3 class="mere-empty-title">No clients yet</h3>',
    );
    expect(markup).toContain(
      "<p>Register an app to let it ask for a token.</p>",
    );
    expect(markup).toContain('<button type="button">New client</button>');
  });

  it("draws a Lucide inbox icon hidden from assistive technology", () => {
    expect(markup).toMatch(/<svg[^>]*class="[^"]*mere-icon[^"]*"/);
    expect(markup).toContain("lucide-inbox");
    expect(markup).toContain('aria-hidden="true"');
  });
});

describe("ErrorAlert", () => {
  const markup = renderToStaticMarkup(
    <ErrorAlert message="The client could not be saved">
      <p>Try again.</p>
    </ErrorAlert>,
  );

  it("is a danger alert that interrupts a screen reader", () => {
    expect(markup).toContain(
      '<div class="mere-alert mere-alert-danger" role="alert">',
    );
  });

  it("carries the circle-alert icon Mere gives a danger alert", () => {
    expect(markup).toContain("lucide-circle-alert");
  });

  it("titles the alert with the message and puts the detail beneath", () => {
    expect(markup).toContain(
      '<div class="mere-alert-body"><p class="mere-alert-title">The client could not be saved</p><p>Try again.</p></div>',
    );
  });
});

describe("InfoAlert", () => {
  const markup = renderToStaticMarkup(<InfoAlert>Saved.</InfoAlert>);

  it("is an info alert announced politely", () => {
    expect(markup).toContain(
      '<div class="mere-alert mere-alert-info" role="status">',
    );
    expect(markup).toContain("lucide-info");
    expect(markup).toContain('<div class="mere-alert-body">Saved.</div>');
  });
});

describe("ShownOnce", () => {
  const markup = renderToStaticMarkup(
    <ShownOnce title="Client secret" value="s3cr3t" />,
  );

  it("is a warning alert with the triangle-alert icon", () => {
    expect(markup).toContain(
      '<div class="mere-alert mere-alert-warning" role="status">',
    );
    expect(markup).toContain("lucide-triangle-alert");
    expect(markup).toContain('<p class="mere-alert-title">Client secret</p>');
  });

  it("offers the value with a way to copy it", () => {
    // A secret is a generated identifier, not code, so it is set as text.
    expect(markup).toContain("<span>s3cr3t</span>");
    expect(markup).not.toContain("<code");
    expect(markup).toContain('aria-label="Copy Client secret"');
  });
});

describe("Loading", () => {
  it("shows a decorative spinner beside text that says what is loading", () => {
    const markup = renderToStaticMarkup(<Loading label="Loading clients…" />);
    expect(markup).toContain('role="status"');
    expect(markup).toContain(
      '<span class="mere-spinner" aria-hidden="true"></span>',
    );
    expect(markup).toContain("Loading clients…");
  });

  it("says Loading when it is given no label", () => {
    expect(renderToStaticMarkup(<Loading />)).toContain("Loading…");
  });
});

describe("DetailList and DetailRow", () => {
  const markup = renderToStaticMarkup(
    <DetailList>
      <DetailRow label="Issuer">
        https://signet.example.org/t/demo/e/a
      </DetailRow>
    </DetailList>,
  );

  it("is a Mere key-value list with each pair wrapped in a div", () => {
    expect(markup).toBe(
      '<dl class="mere-kv"><div><dt>Issuer</dt><dd>https://signet.example.org/t/demo/e/a</dd></div></dl>',
    );
  });
});

describe("CopyableValue", () => {
  const markup = renderToStaticMarkup(
    <CopyableValue value="cardiac-risk" label="client ID" />,
  );

  it("shows the value as text that wraps rather than scrolls", () => {
    // A scrolling region would need to be focusable to be reachable from the
    // keyboard; wrapping needs nothing. Issuers, URLs and identifiers are not
    // code, so they take the body face and no code background.
    expect(markup).toContain('class="signet-copyable"');
    expect(markup).toContain("<span>cardiac-risk</span>");
    expect(markup).not.toContain("<code");
  });

  it("copies with a quiet, small, icon-only button named for the value", () => {
    expect(markup).toContain(
      'class="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"',
    );
    expect(markup).toContain('aria-label="Copy client ID"');
    expect(markup).toContain("lucide-copy");
  });

  it("is named plain Copy when no label is given", () => {
    expect(renderToStaticMarkup(<CopyableValue value="x" />)).toContain(
      'aria-label="Copy"',
    );
  });
});
