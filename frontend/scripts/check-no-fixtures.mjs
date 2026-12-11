// Fails the build if test fixtures could reach users (§21.3 D-4):
//  1. no file under src/ imports from tests/ or fixtures/
//  2. the canary string carried by every fixture never appears in dist/
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
const CANARY = 'FIXTURE-ONLY-DO-NOT-SHIP'
const walk = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)]))
let bad = 0
for (const f of walk('src')) {
  const s = readFileSync(f, 'utf8')
  if (/from\s+['"][^'"]*(\/tests\/|\/fixtures\/)/.test(s)) { console.error(`${f}: imports test code`); bad++ }
  if (s.includes(CANARY)) { console.error(`${f}: contains the fixture canary`); bad++ }
}
try {
  for (const f of walk('dist')) if (readFileSync(f).includes(CANARY)) { console.error(`${f}: fixture canary in the production bundle`); bad++ }
} catch { console.error('dist/ missing: run npm run build first'); bad++ }
if (bad) process.exit(1)
console.log('check-no-fixtures: clean')
