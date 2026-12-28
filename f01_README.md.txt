# npmvet

Static review of Node project configuration without running npm or touching
the registry. It reads `package.json` and `.npmrc` files and points at the
supply-chain problems a code review usually skips: install-time scripts that
download and run code, dependencies left on `*` or `latest`, git dependencies
without a commit hash, plain `git://` and `http://` sources, plain http
registries, disabled TLS verification, literal npm tokens committed in
`.npmrc`, and prerelease pins.

Standard library only. No `npm`, no `npm audit`, no lockfile parser.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `script-pipe-to-shell` | high | A script in `package.json` pipes a download into `sh`, `bash` or `node`. |
| `http-registry` | high | `.npmrc` sets `registry` or `@scope:registry` to a plain `http://` URL. |
| `strict-ssl-disabled` | high | `.npmrc` sets `strict-ssl=false`. |
| `npmrc-auth-token` | high | `.npmrc` holds a literal `_authToken`, `_auth` or `_password` value. |
| `http-dependency` | high | A dependency is an `http://` tarball URL. |
| `insecure-git-dependency` | high | A dependency uses `git://` or `git+http://`. |
| `install-script` | medium | `preinstall`, `install` or `postinstall` runs automatically on npm install. |
| `wildcard-dependency` | medium | A dependency is `*`, `x`, `latest` or an empty range. |
| `unpinned-git-dependency` | medium | A git or GitHub shorthand dependency has no 40-character commit hash. |
| `audit-disabled` | low | `.npmrc` sets `audit=false`. |
| `file-dependency` | low | A dependency is a `file:` or `link:` path. |
| `prerelease-dependency` | low | A dependency spec allows a prerelease version (`1.2.3-beta.1`). |
| `lockfile-missing` | low | `package.json` has no `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` or `pnpm-lock.yaml`. |

Token values that come from the environment (`${NPM_TOKEN}`) are not
reported.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m npmvet --help
```

## Usage

```console
$ npmvet .
$ npmvet path/to/package.json
$ npmvet --format json
$ npmvet web/ --fail-on medium
$ npmvet --list-rules
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1 (default `high`).
- `--list-rules` - print every rule id and its severity, then exit.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one finding,
`2` nothing readable was scanned.

Directories are walked for `package.json` and `.npmrc`; `node_modules`,
`.git`, `.hg`, `.svn`, `.venv` and `venv` are skipped. The lockfile check
looks in the directory of `package.json` and its parent, so a workspace
package under a repository root with one lockfile is fine.

## Example

`examples/package.json` and `examples/.npmrc` in this repository:

```console
$ npmvet examples --fail-on high
HIGH package.json             script-pipe-to-shell
       scripts.postinstall pipes a download straight into a shell
       scripts.postinstall
HIGH .npmrc                   http-registry
       @example:registry points at a plain http registry: http://npm.example.com/
       @example:registry
HIGH .npmrc                   http-registry
       registry points at a plain http registry: http://mirror.example.com/
       registry
HIGH .npmrc                   strict-ssl-disabled
       strict-ssl is disabled; registry TLS certificates are not verified
       strict-ssl
HIGH .npmrc                   npmrc-auth-token
       //npm.example.com/:_authToken holds a literal credential in a file that is easy to commit
       //npm.example.com/:_authToken
HIGH package.json             http-dependency
       tool is fetched from a plain http tarball URL: http://registry.example.com/tool-1.0.0.tgz
       dependencies.tool
HIGH package.json             insecure-git-dependency
       legacy-cli is fetched over an unauthenticated or plaintext git URL: git://github.com/example/legacy-cli.git
       dependencies.legacy-cli
...
summary: 7 high, 5 medium, 4 low in 2 package.json and 2 .npmrc file(s)
```

`examples/clean` has a pinned `package.json`, a lockfile and a strict
`.npmrc`:

```console
$ npmvet examples/clean
npmvet: no findings in 1 package.json and 1 .npmrc file(s)
```

The text output prints one block per finding; `--format json` returns an
object with `files_scanned`, `packages_scanned`, `npmrc_files_scanned`,
`summary` (counts by severity) and `findings` (each with `rule`, `severity`,
`message`, `subject` and `source`).

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## Limitations

npmvet is a static text review. It does not parse lockfiles, resolve ranges
or fetch registry metadata, so it cannot tell whether a given version is
malicious or deprecated; it only flags the shapes of configuration that make
a project easy to compromise. Findings are clues for review.

## License

MIT
