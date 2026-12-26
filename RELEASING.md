# Releasing

The four packages (`@stealthmark/core`, `@stealthmark/express`, `@stealthmark/next`, `@stealthmark/cli`) are released together, with the same version number.

Pushing a tag that matches `v*` runs [`.github/workflows/release.yml`](./.github/workflows/release.yml). It builds, typechecks and tests, checks that the tag equals every package version, installs `npm@11.21.2`, then publishes via npm Trusted Publishing (OIDC) with `npm publish --provenance --access public --loglevel=verbose` in this order: core, express, next, cli.

## Trusted Publishing setup (once per package)

The workflow uses tokenless GitHub Actions OIDC (`id-token: write`) and does not read `NPM_TOKEN`. Before publishing a new release, confirm on `npmjs.com` (*Package Settings → Trusted Publisher*) that **all four packages** (`@stealthmark/core`, `@stealthmark/express`, `@stealthmark/next`, `@stealthmark/cli`) are linked to:

1. **Provider:** GitHub Actions
2. **Organization or user:** `stealthmark-io`
3. **Repository:** `stealthmark-sdk`
4. **Workflow filename:** `release.yml`
5. **Environment name:** *(leave empty)*

Provenance needs the workflow permission `id-token: write` (already set) and a public repository whose URL matches the `repository` field in each `package.json` (it does). If npm rejects an OIDC token exchange, `--loglevel=verbose` prints the registry error body instead of only `ENEEDAUTH`.

## Every release

1. Check that main is green in CI, then bump the version in all four `packages/*/package.json` files to the same stable `x.y.z` (the workflow rejects prerelease versions).
2. Bump the `@stealthmark/core` range in the `dependencies` of `next`, `express` and `cli` if the new version is outside it. For `0.x` versions `^0.1.0` does not match `0.2.0`.
3. Update the hard-coded `VERSION` constant in `packages/cli/src/bin.ts` so `stealthmark --version` matches.
4. Refresh the lockfile and run the checks locally:

   ```bash
   npm install
   npm run build && npm run typecheck && npm test
   npm pack --dry-run -w @stealthmark/core -w @stealthmark/express -w @stealthmark/next -w @stealthmark/cli
   ```

   The `--dry-run` lists what would be in each tarball and publishes nothing.
5. Open a pull request to `main`, wait for required CI checks to pass, and merge it.
6. Tag the merged commit on `main` and push only that tag (never `--tags`):

   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```

7. Watch the Release run in the Actions tab. When it is green, check `npm view @stealthmark/core version` and that each package page on npmjs.com shows the provenance statement.

## If a run fails halfway

Published versions are immutable. If core was published and a later package failed, do not try to overwrite it: fix the cause, bump to the next patch version in all four packages and release again from step 1.
