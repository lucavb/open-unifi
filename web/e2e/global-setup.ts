import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** Builds the controller once; go:embed picks up the bundle `npm run e2e` built. */
export default function globalSetup(): void {
    const root = fileURLToPath(new URL('../..', import.meta.url));
    if (!existsSync(root + '/internal/adminapi/static/dist/index.html')) {
        throw new Error('console bundle missing: run `npm run build` first');
    }
    execFileSync('go', ['build', '-o', root + '/web/test-results-bin/openunifi', './cmd/openunifi'], {
        cwd: root,
        stdio: 'inherit',
    });
}
