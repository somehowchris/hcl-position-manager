'use client'

import { useConfig, useRouter } from 'vocs'

/**
 * The page's Markdown twin, named the way Vocs names it: `/guides/cli` -> `/guides/cli.md`,
 * `/` -> `/index.md`, under the base path.
 */
function markdownHref(basePath: string, path: string): string {
  const base = basePath.replace(/\/+$/, '')
  const page = path.replace(/\/+$/, '')
  return `${base}${page === '' ? '/index' : page}.md`
}

/**
 * One plain link to the page's Markdown mirror, where Vocs' "Copy page for AI" button sat until
 * `showAskAi: false` turned it off together with Ask AI. Vocs renders the outline, and so this
 * slot, on wide screens only.
 */
export function OutlineFooter() {
  const { basePath } = useConfig()
  const { path } = useRouter()
  return (
    <a data-v-link="" href={markdownHref(basePath, path)}>
      View as Markdown
    </a>
  )
}
