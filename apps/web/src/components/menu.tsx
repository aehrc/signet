/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Mere's menu: a list of actions opened from a button.
 *
 * Mere ships the look and leaves the behaviour to the project, which supplies the
 * ARIA menu button pattern its component reference spells out:
 *
 * - Click, Enter, Space or Down on the trigger opens the menu and focuses the
 *   first item; Up opens it on the last.
 * - Up and Down move between items and wrap; Home and End go to the ends. The keys
 *   are decided by {@link rovingIndex}.
 * - Choosing an item closes the menu, returns focus to the trigger and then runs
 *   the item, so an item that opens a dialog moves focus into it and the dialog
 *   returns focus to the trigger when it closes.
 * - Escape closes and returns focus to the trigger. Tab and a press outside close
 *   without moving focus.
 * - A disabled item can still be focused, and does nothing when chosen.
 *
 * Author: John Grimes
 */

import { ChevronDownIcon } from "lucide-react";
import { Fragment, useEffect, useId, useRef, useState } from "react";

import { rovingIndex } from "./roving.js";

import type { KeyboardEvent, ReactNode } from "react";

/** One action in a {@link MenuButton}. */
export interface MenuItem {
  readonly key: string;
  readonly label: ReactNode;
  /** A Lucide icon with the `mere-icon` class, shown before the label. */
  readonly icon?: ReactNode;
  readonly onSelect: () => void;
  readonly disabled?: boolean;
  /** A destructive action, set last after a divider. */
  readonly danger?: boolean;
}

interface MenuButtonProps {
  /** The trigger's accessible name: what pressing it reveals. */
  readonly label: string;
  /** What the trigger shows. */
  readonly trigger: ReactNode;
  readonly items: readonly MenuItem[];
  /** Aligns the menu with the trigger's end edge, for a trigger at the right. */
  readonly end?: boolean;
}

/** Whether the menu is open, and which item to focus once it is. */
type MenuState =
  { readonly open: false } | { readonly open: true; readonly focus: number };

/**
 * A button that opens a menu of actions.
 *
 * @returns The trigger and its menu inside a Mere anchor.
 */
export function MenuButton({
  label,
  trigger,
  items,
  end = false,
}: Readonly<MenuButtonProps>) {
  const id = useId();
  const triggerId = `${id}-trigger`;
  const menuId = `${id}-menu`;
  const [state, setState] = useState<MenuState>({ open: false });
  const anchor = useRef<HTMLDivElement>(null);
  const triggerButton = useRef<HTMLButtonElement>(null);
  const itemButtons = useRef<(HTMLButtonElement | null)[]>([]);

  const close = (returnFocus: boolean) => {
    setState({ open: false });
    if (returnFocus) {
      triggerButton.current?.focus();
    }
  };

  // Focus follows the state, once the menu has been rendered visible.
  const focus = state.open ? state.focus : undefined;
  useEffect(() => {
    if (focus !== undefined) {
      itemButtons.current[focus]?.focus();
    }
  }, [focus]);

  // A press anywhere outside the anchor closes the menu without moving focus.
  useEffect(() => {
    if (!state.open) {
      return;
    }
    const onPointerDown = (event: PointerEvent) => {
      if (!anchor.current?.contains(event.target as Node)) {
        setState({ open: false });
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [state.open]);

  const onTriggerKeyDown = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setState({
        open: true,
        focus: event.key === "ArrowDown" ? 0 : items.length - 1,
      });
    }
  };

  const onMenuKeyDown = (event: KeyboardEvent) => {
    if (!state.open) {
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      close(true);
      return;
    }
    if (event.key === "Tab") {
      close(false);
      return;
    }
    const next = rovingIndex(event.key, state.focus, items.length, "vertical");
    if (next !== undefined) {
      event.preventDefault();
      setState({ open: true, focus: next });
    }
  };

  const firstDanger = items.findIndex((item) => item.danger === true);

  return (
    <div className="mere-anchor" ref={anchor}>
      <button
        ref={triggerButton}
        type="button"
        id={triggerId}
        className="mere-btn mere-btn-quiet"
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={state.open}
        aria-controls={menuId}
        onClick={() => {
          if (state.open) {
            close(false);
          } else {
            setState({ open: true, focus: 0 });
          }
        }}
        onKeyDown={onTriggerKeyDown}
      >
        <span className="signet-truncate">{trigger}</span>
        <ChevronDownIcon className="mere-icon" />
      </button>
      {/* The keys belong to the menu as a whole, so they are handled where they
          bubble to rather than on each item. */}
      {/* eslint-disable-next-line jsx-a11y/interactive-supports-focus */}
      <div
        className={end ? "mere-menu mere-menu-end" : "mere-menu"}
        id={menuId}
        role="menu"
        aria-labelledby={triggerId}
        hidden={!state.open}
        onKeyDown={onMenuKeyDown}
      >
        {items.map((item, index) => (
          <Fragment key={item.key}>
            {index === firstDanger && index > 0 ? <hr /> : null}
            <button
              ref={(element) => {
                itemButtons.current[index] = element;
              }}
              type="button"
              role="menuitem"
              tabIndex={-1}
              className={
                item.danger === true
                  ? "mere-menu-item mere-menu-item-danger"
                  : "mere-menu-item"
              }
              aria-disabled={item.disabled === true ? true : undefined}
              onClick={() => {
                if (item.disabled === true) {
                  return;
                }
                close(true);
                item.onSelect();
              }}
            >
              {item.icon}
              {item.label}
            </button>
          </Fragment>
        ))}
      </div>
    </div>
  );
}
