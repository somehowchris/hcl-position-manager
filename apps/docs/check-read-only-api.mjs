// Inspect the published bundle so a Vocs upgrade cannot silently restore Try.
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const root = 'docs/dist/public'
let references = 0
for (const file of readdirSync(root, { recursive: true })) {
  if (!/\.(html|js)$/.test(file)) continue
  const source = readFileSync(join(root, file), 'utf8')
  if (/data-v-openapi-(test-request|playground-root)|vocs:openapi-auth:/.test(source))
    throw new Error(`Live OpenAPI playground or auth persistence in ${file}`)
  if (/^api\/[^/]+\/index\.html$/.test(file.replaceAll('\\', '/'))) {
    if (!source.includes('http://127.0.0.1:8080')) throw new Error(`Missing loopback URL in ${file}`)
    references++
  }
}
if (!references) throw new Error('No API references found')
console.log(`Verified ${references} read-only API references with loopback samples.`)
