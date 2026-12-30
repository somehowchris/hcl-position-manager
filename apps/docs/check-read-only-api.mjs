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
    // The RSC payload also contains URLs. Check the actual initial request
    // markup so the page cannot ship empty bars while Shiki is loading.
    const requests = source.split('<div data-v-openapi-sample-request-body="true">').slice(1)
    if (!requests.length) throw new Error(`Missing API request samples in ${file}`)
    for (const request of requests) {
      const end = request.indexOf('</code>')
      const sample = request.slice(0, end)
      if (
        end < 0 ||
        /aria-hidden="true"|data-v-code-skeleton/.test(sample) ||
        !sample.includes('<code><span class="line">curl ') ||
        !sample.includes('http://127.0.0.1:8080')
      )
        throw new Error(`Missing readable loopback request in ${file}`)
      if (sample.includes('</span><span class="line"'))
        throw new Error(`Missing newline between request lines in ${file}`)
    }
    references++
  }
}
if (!references) throw new Error('No API references found')
console.log(`Verified ${references} read-only API references with loopback samples.`)
