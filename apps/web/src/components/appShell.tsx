/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The frame shared by the console, the end-user auth pages and the developer
 * portal, so all three surfaces stay visually identical.
 *
 * Two frames, not one. {@link AppShell} is Mere's app shell and is what an
 * operator works inside; {@link CentredShell} is a single panel on an empty page,
 * for the moments where there is exactly one thing to do - signing in, choosing a
 * tenant, consenting. Giving those a side navigation would offer navigation that
 * either does not work yet or is not the point. Mere has no layout for the
 * second, so it is composed from a panel and the brand mark.
 *
 * The top bar names the tenant in text and carries no logo. A logo at the top
 * bar's height is too small to read, and beside the name it repeats it.
 *
 * The console has four destinations, which is within the two to five Mere allows
 * a bottom bar: below 48rem the side navigation moves to the foot of the screen,
 * where a thumb reaches it, and there is no drawer to open. Sizing for touch comes
 * from Mere's density tokens, which follow the pointer, so nothing here is sized
 * for a phone by hand.
 *
 * Author: John Grimes
 */

import { useId } from "react";
import { Link, NavLink } from "react-router";

import { BrandMark } from "./brandMark.js";

import type { ReactNode } from "react";

interface AppShellProps {
  /** Shown in the top bar: the tenant's name. */
  readonly title: string;
  /** Where the brand and title link to. Omit for a frame with no home. */
  readonly home?: string;
  /** {@link NavItem}s, laid out as a side navigation or a bottom bar. */
  readonly navigation?: ReactNode;
  /** Rendered at the end of the top bar: tenant switcher, account menu. */
  readonly topbarEnd?: ReactNode;
  readonly children: ReactNode;
}

/**
 * The console's frame: a top bar, the destinations and the main region.
 *
 * @returns The Mere app shell around the page.
 */
export function AppShell({
  title,
  home,
  navigation,
  topbarEnd,
  children,
}: Readonly<AppShellProps>) {
  const brand = <span className="signet-topbar-title">{title}</span>;

  return (
    <div className="mere-shell">
      <header className="mere-topbar">
        {home === undefined ? (
          <span className="mere-topbar-brand signet-topbar-brand">{brand}</span>
        ) : (
          <Link className="mere-topbar-brand signet-topbar-brand" to={home}>
            {brand}
          </Link>
        )}
        {topbarEnd === undefined ? null : (
          <div className="mere-topbar-end">{topbarEnd}</div>
        )}
      </header>
      <div className="mere-shell-body">
        {navigation === undefined ? null : (
          <nav className="mere-sidenav mere-sidenav-bottom" aria-label="Main">
            <ul className="mere-sidenav-list">{navigation}</ul>
          </nav>
        )}
        <main className="mere-main">{children}</main>
      </div>
    </div>
  );
}

interface NavItemProps {
  readonly to: string;
  /** Match the route exactly, for a destination every other route sits under. */
  readonly end?: boolean;
  /** A Lucide icon, shown before the label and above it on a phone. */
  readonly icon: ReactNode;
  /** One word, or two short ones: a longer label is cut off in the bottom bar. */
  readonly children: ReactNode;
}

/**
 * One destination of the {@link AppShell}'s navigation.
 *
 * `NavLink` sets `aria-current="page"` on the destination the reader is on, which
 * is the attribute Mere styles, so the visual and the accessible state agree.
 *
 * @returns A list item holding the link.
 */
export function NavItem({
  to,
  end = false,
  icon,
  children,
}: Readonly<NavItemProps>) {
  return (
    <li>
      <NavLink className="mere-sidenav-link" to={to} end={end}>
        {icon}
        {children}
      </NavLink>
    </li>
  );
}

interface CentredShellProps {
  readonly title: string;
  /** One sentence saying where the reader is and what is being asked of them. */
  readonly subtitle?: ReactNode;
  readonly children: ReactNode;
}

/**
 * A single panel on an empty page, for a surface with one thing to do.
 *
 * @returns The brand mark above a panel holding the task.
 */
export function CentredShell({
  title,
  subtitle,
  children,
}: Readonly<CentredShellProps>) {
  const titleId = useId();

  return (
    <main className="signet-centred">
      <BrandMark />
      <section className="mere-panel" aria-labelledby={titleId}>
        <div className="mere-panel-body">
          <div className="signet-heading">
            <h1 id={titleId}>{title}</h1>
            {subtitle === undefined ? null : (
              <p className="signet-lede">{subtitle}</p>
            )}
          </div>
          {children}
        </div>
      </section>
    </main>
  );
}
