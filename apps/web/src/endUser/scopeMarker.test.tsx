/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The scope list marker, asserted from server-rendered markup.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { ScopeMarker } from "./scopeMarker.js";

describe("ScopeMarker", () => {
  it("marks a write scope with a warning-toned alert icon", () => {
    const markup = renderToStaticMarkup(<ScopeMarker writes />);
    expect(markup).toContain("lucide-triangle-alert");
    expect(markup).toContain("signet-scope-write");
  });

  it("marks a read scope with a muted dot", () => {
    const markup = renderToStaticMarkup(<ScopeMarker writes={false} />);
    expect(markup).toContain("lucide-circle-small");
    expect(markup).toContain("signet-scope-read");
    expect(markup).not.toContain("lucide-triangle-alert");
  });

  it("sizes its icon with Mere's icon token", () => {
    // `mere-icon` follows the density, so the marker grows with the text
    // beside it on a phone.
    expect(renderToStaticMarkup(<ScopeMarker writes />)).toMatch(
      /<svg [^>]*class="[^"]*\bmere-icon\b/,
    );
  });

  it("hides itself from assistive technology", () => {
    // The marker decorates the scope description; the words carry the meaning.
    const markup = renderToStaticMarkup(<ScopeMarker writes />);
    expect(markup).toMatch(/^<span aria-hidden="true"/);
  });

  it("sits in a box of its own that does not shrink", () => {
    // In a flex row a 16px icon is the item a browser will shrink first, and a
    // squashed marker is the difference between a read and a write going
    // unnoticed on a narrow screen. `signet-scope-marker` holds it at full size,
    // centred on the first line of the description.
    const markup = renderToStaticMarkup(<ScopeMarker writes={false} />);
    expect(markup).toContain('class="signet-scope-marker"');
  });
});
