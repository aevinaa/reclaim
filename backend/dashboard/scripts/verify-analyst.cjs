// Component output checks, not browser/layout automation. Uses the project's
// installed compiler so no separate TS transpiler or test framework is needed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const { transformSync } = require('next/dist/build/swc');

async function main() {
  const filename = path.resolve(__dirname, '../app/trust-console.tsx');
  const { code } = transformSync(fs.readFileSync(filename, 'utf8'), {
    filename,
    jsc: { parser: { syntax: 'typescript', tsx: true }, transform: { react: { runtime: 'automatic' } }, target: 'es2022' },
    module: { type: 'commonjs' },
  });
  const compiled = new Module(filename, module);
  compiled.filename = filename;
  compiled.paths = Module._nodeModulePaths(path.dirname(filename));
  compiled._compile(code, filename);
  const render = data => renderToStaticMarkup(React.createElement(compiled.exports.TrustConsole, { data, busy: '', mutate() {}, api: 'http://127.0.0.1:8200' }));
  assert.match(render({ analyst: { status: 'DISABLED', assessments: [] } }), /analyst is turned off/);
  assert.match(render({ analyst: { status: 'WAITING', assessments: [] } }), /Waiting for fresh peer evidence/);
  assert.match(render({ analyst: { status: 'ANALYZING', assessments: [] } }), /Analyzing the latest change/);
  assert.match(render({ analyst: { status: 'STALE', stale: true, assessments: [] } }), /Previous assessments are out of date/);
  assert.match(render({ analyst: { status: 'UNAVAILABLE', error: 'Ollama unreachable', assessments: [] } }), /Ollama unreachable/);
  const report = { status: 'READY', model: 'test-model', generated_at: new Date().toISOString(), evidence_at: new Date().toISOString(), latency_ms: 10,
    assessments: [{ peer_id: 'peer-1', classification: 'UNKNOWN', explanation: '<script>untrusted()</script>', recommendation: 'Inspect connectivity.' }] };
  const html = render({ analyst: report });
  assert.ok(html.includes('&lt;script&gt;untrusted()&lt;/script&gt;'));
  assert.ok(!html.includes('<script>untrusted()'));
  console.log('PASS analyst states and untrusted model text escaping');
  if (process.argv.includes('--live')) {
    const response = await fetch('http://127.0.0.1:8200/api/state', { signal: AbortSignal.timeout(10000) });
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.analyst.status, 'READY');
    assert.equal(data.analyst.stale, false);
    assert.equal(data.analyst.assessments.length, 5);
    const liveHtml = render(data);
    for (const assessment of data.analyst.assessments) {
      assert.ok(liveHtml.includes(assessment.peer_id));
      assert.ok(liveHtml.includes(assessment.classification.replaceAll('_', ' ')));
    }
    assert.ok(liveHtml.includes(data.analyst.model));
    console.log('PASS live model and five assessments render in the dashboard component');
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
