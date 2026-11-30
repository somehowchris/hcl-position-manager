'use client'

import { useConfig, useRouter } from 'vocs'

/**
 * The page's Markdown twin, named the way Vocs names it: `/guides/cli` -> `/guides/cli.md`,
 * `/` -> `/index.md`, under the base path. Vocs does not export its own naming, so `docs assemble`
 * checks that every page's `rel="alternate"` Markdown link still follows this one.
 */
function markdownHref(basePath: string, path: string): string {
  const base = basePath.replace(/\/+$/, '')
  const page = path.replace(/\/+$/, '')
  return `${base}${page === '' ? '/index' : page}.md`
}

/**
 * One plain link to the page's Markdown mirror, where Vocs' "Copy page for AI" button sat until
 * `showAskAi: false` turned it off together with Ask AI. It is styled like that button and the
 * outline entries (`.hpm-outline-link` in `_root.css`). Vocs renders the outline, and so this
 * slot, only from 1376px up and only on pages with an outline (not on `/` or any `/api` page).
 */
export function OutlineFooter() {
  const { basePath } = useConfig()
  const { path } = useRouter()
  return (
    <a className="hpm-outline-link" href={markdownHref(basePath, path)}>
      View as Markdown
    </a>
  )
}

// Vocs' slots plugin imports all three slot names; the two we do not use are exported as
// undefined, like Vocs' own fallback, so the build log carries no IMPORT_IS_UNDEFINED warning.
export const Footer = undefined
export const SidebarHeader = undefined
