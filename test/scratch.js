// Temporary directories are removed when the test process ends, once every after-hook has closed what it opened:
// hooks run in the order they were registered, and Windows cannot delete a database that is still open.
import { rmSync } from 'node:fs';

const directories = new Set();
process.once('exit', () => { for (const directory of directories) rmSync(directory, { recursive: true, force: true }); });

export const discard = (directory) => { directories.add(directory); };
