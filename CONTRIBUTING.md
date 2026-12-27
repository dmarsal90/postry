# Contributing

Project documentation is written in Spanish; code and technical messages are in English. Keep changes small, add tests for behavior, and record evidence in `docs/STATUS.md`. Run `npm test`, `npm run check`, and `npm run pack:check`. Do not add public listeners, live mail delivery, credentials, or external services to default tests. Never publish artifacts from this early prototype.

## Build

Modules are moving to strict TypeScript. Edit the `.ts` file, run `npm run build` (also part of `npm run check`) and commit both: the `.js` beside it is generated, and it is versioned so that a clone works without lifecycle scripts.
