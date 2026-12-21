/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The ids that tie a tab of `TabList` to its panel, kept out of the component's
 * module so the panels' owner can name them too.
 *
 * Author: John Grimes
 */

/**
 * The ids that link a tab to its panel.
 *
 * @param prefix - Distinguishes this tab list from any other on the page.
 * @param id - The tab's own id within the list.
 * @returns The id of the tab and the id of the panel it controls.
 * @example
 * ```tsx
 * const ids = tabIds("policy", "code");
 * <div role="tabpanel" id={ids.panel} aria-labelledby={ids.tab} tabIndex={0} />
 * ```
 */
export function tabIds(prefix: string, id: string) {
  return { tab: `${prefix}-tab-${id}`, panel: `${prefix}-panel-${id}` };
}
