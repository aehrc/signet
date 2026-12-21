/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The dialog, the menu button, the tab list and the icon button, asserted from
 * server-rendered markup against their Mere contracts.
 *
 * Static markup shows each in its resting state - the dialog before
 * `showModal()`, the menu closed - which is where the ARIA wiring the behaviour
 * relies on has to be right. The keys that move focus are decided by
 * `rovingIndex`, tested in `roving.test.ts`; the keys themselves - focus moving,
 * menus opening and closing, a dialog handing focus back - are driven in a
 * browser by `e2e/tests/keyboard.spec.ts`.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { Dialog } from "./dialog.js";
import { IconButton } from "./iconButton.js";
import { MenuButton } from "./menu.js";
import { tabIds } from "./tabIds.js";
import { TabList } from "./tabs.js";

/** Does nothing; the components need handlers to render. */
function ignore(): void {
  // Static markup never fires an event.
}

/** The opening tag of the first element carrying `marker`. */
function tagWith(markup: string, marker: string): string {
  return (
    new RegExp(String.raw`<[a-z]+\b[^>]*${marker}[^>]*>`).exec(markup)?.[0] ??
    ""
  );
}

describe("Dialog", () => {
  const markup = renderToStaticMarkup(
    <Dialog title="Passkeys" onClose={ignore}>
      <p>body</p>
    </Dialog>,
  );

  it("is a native dialog with Mere's class, named by its title", () => {
    const titleId = /<h2 class="mere-dialog-title" id="([^"]+)"/.exec(
      markup,
    )?.[1];
    expect(titleId).toBeDefined();
    expect(markup).toStartWith(
      `<dialog class="mere-dialog" aria-labelledby="${titleId ?? ""}">`,
    );
  });

  it("renders closed, leaving showModal to open it with focus trapped", () => {
    expect(tagWith(markup, 'mere-dialog"')).not.toContain("open");
  });

  it("offers a quiet, small icon button named Close in its header", () => {
    expect(markup).toContain('class="mere-dialog-header"');
    expect(tagWith(markup, 'aria-label="Close"')).toContain(
      'class="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"',
    );
    expect(markup).toContain("lucide-x");
  });

  it("puts its children in the dialog body", () => {
    expect(markup).toContain('<div class="mere-dialog-body"><p>body</p></div>');
  });
});

describe("MenuButton", () => {
  const markup = renderToStaticMarkup(
    <MenuButton
      label="Account menu for alex@example.org"
      trigger="alex@example.org"
      end
      items={[
        { key: "passkeys", label: "Passkeys", onSelect: ignore },
        {
          key: "sign-out",
          label: "Sign out",
          onSelect: ignore,
          disabled: true,
        },
        { key: "delete", label: "Delete", onSelect: ignore, danger: true },
      ]}
    />,
  );
  const trigger = tagWith(markup, 'aria-haspopup="menu"');
  const menu = tagWith(markup, 'role="menu"');

  it("anchors the menu to its trigger", () => {
    expect(markup).toStartWith('<div class="mere-anchor">');
  });

  it("names the trigger and says it opens a closed menu", () => {
    expect(trigger).toContain('aria-label="Account menu for alex@example.org"');
    expect(trigger).toContain('aria-expanded="false"');
    expect(trigger).toContain('class="mere-btn mere-btn-quiet"');
  });

  it("links the trigger and the menu in both directions", () => {
    const triggerId = /id="([^"]+)"/.exec(trigger)?.[1];
    const menuId = /id="([^"]+)"/.exec(menu)?.[1];
    expect(trigger).toContain(`aria-controls="${menuId ?? ""}"`);
    expect(menu).toContain(`aria-labelledby="${triggerId ?? ""}"`);
  });

  it("hides the menu until it is opened, aligned to the trigger's end", () => {
    expect(menu).toContain('class="mere-menu mere-menu-end"');
    expect(menu).toContain('hidden=""');
  });

  it("renders each item as a menu item kept out of the tab order", () => {
    expect(markup.match(/role="menuitem"/g)).toHaveLength(3);
    expect(markup.match(/tabindex="-1"/g)).toHaveLength(3);
  });

  it("keeps a disabled item focusable but marked disabled", () => {
    const item = tagWith(markup, 'aria-disabled="true"');
    expect(item).toContain('role="menuitem"');
    expect(item).not.toContain('disabled=""');
  });

  it("marks a destructive item and sets it after a divider", () => {
    expect(markup).toContain(
      '<hr/><button type="button" role="menuitem" tabindex="-1" class="mere-menu-item mere-menu-item-danger">Delete</button>',
    );
  });
});

describe("TabList", () => {
  const markup = renderToStaticMarkup(
    <TabList
      label="Policy view"
      idPrefix="policy"
      selected="code"
      onSelect={ignore}
      tabs={[
        { id: "builder", label: "Builder" },
        { id: "code", label: "Code" },
      ]}
    />,
  );

  it("is a Mere tab list with a name", () => {
    expect(markup).toStartWith(
      '<div class="mere-tabs" role="tablist" aria-label="Policy view">',
    );
  });

  it("selects one tab, which alone is in the tab order", () => {
    const code = tagWith(markup, `id="${tabIds("policy", "code").tab}"`);
    const builder = tagWith(markup, `id="${tabIds("policy", "builder").tab}"`);
    expect(code).toContain('aria-selected="true"');
    expect(code).toContain('tabindex="0"');
    expect(builder).toContain('aria-selected="false"');
    expect(builder).toContain('tabindex="-1"');
  });

  it("points each tab at its panel", () => {
    const ids = tabIds("policy", "code");
    expect(tagWith(markup, `id="${ids.tab}"`)).toContain(
      `aria-controls="${ids.panel}"`,
    );
  });
});

describe("IconButton", () => {
  const markup = renderToStaticMarkup(
    <IconButton label="Delete rule" icon={<svg />} onClick={ignore} />,
  );

  it("is a quiet, small, square Mere button named by its label", () => {
    expect(tagWith(markup, 'aria-label="Delete rule"')).toContain(
      'class="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"',
    );
  });

  it("shows the label as a tooltip without announcing it twice", () => {
    expect(markup).toStartWith('<div class="mere-anchor">');
    expect(markup).toContain(
      '<span class="mere-tooltip" aria-hidden="true">Delete rule</span>',
    );
  });

  it("passes disabled through to the button", () => {
    const disabled = renderToStaticMarkup(
      <IconButton label="Move up" icon={<svg />} onClick={ignore} disabled />,
    );
    expect(tagWith(disabled, 'aria-label="Move up"')).toContain('disabled=""');
  });
});
