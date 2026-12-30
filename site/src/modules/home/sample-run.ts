/**
 * One real `pkguard scan` run, captured from the binary at 116 columns against a
 * folder holding an npm app and a uv service. The Advice table is cut; every
 * other character is what the run printed.
 */

export const SAMPLE_COMMAND = "pkguard scan code";

export const SAMPLE_OUTPUT = `Projects (2)
┌─────────┬────────┬───────────┬──────────┬────────┬──────────┐
│ PROJECT │ RESULT │ AUDIT     │ BLOCKING │ ADVICE │ POLICY   │
├─────────┼────────┼───────────┼──────────┼────────┼──────────┤
│ api     │ fail   │ uv: done  │ 1        │ 2      │ standard │
│ web     │ fail   │ npm: done │ 4        │ 5      │ standard │
└─────────┴────────┴───────────┴──────────┴────────┴──────────┘

Blocking (5)
┌──────────┬─────────┬──────────────────────┬────────────────┬──────────────────────────┬──────────────────────────┐
│ SEVERITY │ PROJECT │ CODE                 │ WHERE          │ PROBLEM                  │ FIX                      │
├──────────┼─────────┼──────────────────────┼────────────────┼──────────────────────────┼──────────────────────────┤
│ critical │ web     │ GHSA-xvch-5gv4-984h  │ minimist (npm) │ Prototype Pollution in   │ upgrade to 1.2.8         │
│          │         │                      │                │ minimist                 │                          │
├──────────┼─────────┼──────────────────────┼────────────────┼──────────────────────────┼──────────────────────────┤
│ high     │ web     │ GHSA-35jh-r3h4-6jhm  │ lodash (npm)   │ Command Injection in     │ upgrade to 4.18.1        │
│          │         │                      │                │ lodash                   │                          │
├──────────┼─────────┼──────────────────────┼────────────────┼──────────────────────────┼──────────────────────────┤
│ high     │ web     │ GHSA-r5fr-rjxr-66jc  │ lodash (npm)   │ lodash vulnerable to     │ upgrade to 4.18.1        │
│          │         │                      │                │ Code Injection via       │                          │
│          │         │                      │                │ \`_.template\` imports key │                          │
│          │         │                      │                │ names                    │                          │
├──────────┼─────────┼──────────────────────┼────────────────┼──────────────────────────┼──────────────────────────┤
│ high     │ api     │ min-age.disabled     │ pyproject.toml │ exclude-newer must be at │ tool.uv.exclude-newer:   │
│          │         │                      │                │ least 1 day              │ (unset) -> 1 day         │
├──────────┼─────────┼──────────────────────┼────────────────┼──────────────────────────┼──────────────────────────┤
│ high     │ web     │ scripts.unrestricted │ .npmrc         │ npm ignore-scripts must  │ ignore-scripts: (unset)  │
│          │         │                      │                │ be true, or allowScripts │ -> true                  │
│          │         │                      │                │ with                     │                          │
│          │         │                      │                │ strict-allow-scripts     │                          │
└──────────┴─────────┴──────────────────────┴────────────────┴──────────────────────────┴──────────────────────────┘

FAIL  2 projects, 5 blocking, 7 advice, exit 1
Next: --fix repairs 2 of 5 blocking. Add --dry-run to preview.`;
