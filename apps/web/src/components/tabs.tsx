/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Mere's tabs, for views of the same object that do not each have a URL.
 *
 * Follows the contract in Mere's component reference: the selected tab carries
 * `aria-selected="true"` and is the only one in the tab order, and the Left and
 * Right arrows move the selection, wrapping at the ends. Tabs that are each a
 * page use links in a `nav` instead, and need none of this.
 *
 * Author: John Grimes
 */

import { useRef } from "react";

import { rovingIndex } from "./roving.js";
import { tabIds } from "./tabIds.js";

interface TabListProps<Id extends string> {
  /** Names the tab list. */
  readonly label: string;
  /** Passed to `tabIds` for each tab. */
  readonly idPrefix: string;
  readonly tabs: readonly { readonly id: Id; readonly label: string }[];
  readonly selected: Id;
  readonly onSelect: (id: Id) => void;
}

/**
 * A row of tabs. The caller renders the panels, with ids from `tabIds`.
 *
 * @returns A Mere tab list.
 */
export function TabList<Id extends string>({
  label,
  idPrefix,
  tabs,
  selected,
  onSelect,
}: Readonly<TabListProps<Id>>) {
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);

  return (
    <div className="mere-tabs" role="tablist" aria-label={label}>
      {tabs.map((tab, index) => {
        const ids = tabIds(idPrefix, tab.id);
        const isSelected = tab.id === selected;
        return (
          <button
            key={tab.id}
            ref={(element) => {
              buttons.current[index] = element;
            }}
            type="button"
            role="tab"
            id={ids.tab}
            className="mere-tab"
            aria-selected={isSelected}
            aria-controls={ids.panel}
            tabIndex={isSelected ? 0 : -1}
            onClick={() => {
              onSelect(tab.id);
            }}
            onKeyDown={(event) => {
              const next = rovingIndex(
                event.key,
                index,
                tabs.length,
                "horizontal",
              );
              const target = next === undefined ? undefined : tabs[next];
              if (next === undefined || target === undefined) {
                return;
              }
              event.preventDefault();
              onSelect(target.id);
              buttons.current[next]?.focus();
            }}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}
