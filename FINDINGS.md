# What we found scanning 2,758 NuGet packages' build-time code

This is the research behind `nuget-audit`: a scan of the build and install hooks that the most-used
NuGet packages ship, run with this exact engine. Like the rest of this family
([npm-audit](https://github.com/eltociear/npm-audit/blob/main/FINDINGS.md),
[crate-audit](https://github.com/eltociear/crate-audit/blob/main/FINDINGS.md)), it is calibrated so
that "clean" means clean before any number is reported.

## Method

1. **Ranking.** nuget.org's search API has no documented sort-by-downloads. An empty query returns
   packages in nuget.org's popularity order, but not strictly by downloads (a 10-billion-download
   package was missing from its first 4,000). So we merged the empty-query top 4,000 with the top 100
   of 75 topic queries (`msbuild`, `targets`, `codegen`, `npm`, `docker`, `installer`, `native`, …):
   8,506 unique packages, re-sorted by `totalDownloads`.
2. **Calibration (1,500):** the top 1,500 of that list (≥ 33.7 M downloads each).
3. **Build-heavy supplement (558):** packages from the topic queries with ≥ 1 M downloads that are not
   in either other set. These over-represent MSBuild tooling, code generators and installers, which
   is where build-time attacks would hide.
4. **Held-out (700):** a random sample (seed `20261126`) of ranks 1,501–5,000, scanned with the rules
   frozen in commit `7efa571`, before any of it was looked at.
5. For each package, the latest stable version was read from `api.nuget.org` with HTTP range requests:
   the zip directory, `.nuspec`, `.props`/`.targets`, `tools/*.ps1` and other scripts, 187 MB of text
   in 16,370 files. The 39,208 DLLs and executables were listed, never downloaded. Nothing was
   restored, built or executed. 0 fetch failures.

Scan date: 2026-11-26.

## Headline

| Set | Packages | Ship build files | CRITICAL | HIGH | MEDIUM | Context-blind HIGH+ |
| --- | --- | --- | --- | --- | --- | --- |
| Calibration (top 1,500) | 1,500 | 267 | 0 | 0 | 0 | 3 (0.2%) |
| Build-heavy supplement | 558 | 124 | 0 | 0 | 1 | 8 (1.4%) |
| **Held-out (random 700, rules frozen)** | **700** | **107** | **0** | **0** | **0** | 5 (0.7%) |

**No malicious build-time or install-time code in any of the 2,758 packages.** The one MEDIUM is
described below.

Read the zeros carefully:

- **They were not hard-won.** Unlike npm or MCP, the popular end of NuGet carries very little build
  logic, so there was little to mistake for an attack. Calibration mostly fixed *context* (which
  targets really run, opt-in properties, cross-file property expansion) and *performance*, not false
  positives.
- **The context-blind column understates a naive scanner.** It runs the same, already-tightened
  signatures over every text file in the package with no context rules. A scanner with generic
  `curl`/`Invoke-WebRequest`/`.ssh` rules would flag far more. What it does show is where the noise
  lives: bundled `node_modules`, a whole embedded Python standard library, MSBuild's own SDK targets
  shipped as content, localized UI strings. None of it is run by any hook in the package.

## How much code runs when you build

Across all 2,758 packages:

| Capability | Packages | Share |
| --- | --- | --- |
| Ship `build/` / `buildTransitive/` / `buildMultiTargeting/` files | 498 | 18.1% |
| …with at least one target that runs automatically | 272 | 9.9% |
| `<Exec>` a command from an auto-run target | 29 | 1.1% |
| Inline C# tasks (`CodeTaskFactory` / `RoslynCodeTaskFactory`) | 8 | 0.3% |
| Compiled MSBuild task DLLs (`UsingTask AssemblyFile=`) | 97 | 3.5% |
| Roslyn analyzers / source generators | 130 | 4.7% |
| `tools/install.ps1` | 106 | 3.8% |
| `tools/init.ps1` | 12 | 0.4% |
| Network primitives (`curl`, `Invoke-WebRequest`, `DownloadFile`, `WebClient`, …) in a build target | **0** | 0% |
| Network use in `install.ps1` / `init.ps1` | 1 | <0.1% |

The auto-run `<Exec>` commands are what you would expect. Packages run their own bundled code
generators and compilers (gRPC/XAML/WinRT/Orleans generators, Sass, a formatter), do `--version`
probes for `git`, `func` and container runtimes, `chmod +x` their bundled browser drivers and
binaries on macOS/Linux, and delete their own output folders. A few hand off to external tools that
may use the network themselves (a `helm dependency update`, an error-reporting CLI's opt-in symbol
upload, an `npm run` script). Those are opaque to a text scan and are reported as INFO.
The `install.ps1` scripts are almost all legacy Visual Studio DTE automation (93 of the findings in
install context): marking files copy-to-output, editing project items.

**No popular package downloads anything from a build target.** That makes a download in a
`BeforeTargets="Build"` target a much stronger signal on NuGet than on npm, where installers that
fetch prebuilt binaries are routine.

## What surfaced

- **MEDIUM, install-time network.** One package's `tools/init.ps1` registers the consuming project
  with the vendor's licensing server on install (a signed request with a nonce) and then deletes
  itself. That is disclosed in the script's header and not malicious, but it is exactly the
  execution route the 2023 attack used, and it phones home from a developer machine without a build
  or run. Flagged for a human decision; this signal was added after the held-out scan, which has no
  package it matches.
- **Context the scanner gets right.** An error-reporting SDK's `<Exec>`s and inline task only run when
  its upload property is set, so they score as `build-optin`. A deployment-packaging tool's
  `nuget push … $(ApiKey)` sits behind an opt-in property defaulted to `false` and has no `-k` flag,
  so it is not the worm pattern. Visual Studio's MSBuild runtime package ships `ImportBefore`/
  `ImportAfter` hook *definitions* as content, and that is not a write.

## The incident this is built around

**March 2023, typosquats with `init.ps1` droppers** ([JFrog](https://jfrog.com/blog/attackers-are-starting-to-target-net-developers-with-malicious-code-nuget-packages/)).
Packages like `Coinbase.Core` (impersonating `Coinbase`) were downloaded about 150K times in a month
before NuGet removed them. Their PowerShell ran on install, downloaded a second stage with
`WebClient.DownloadFile` from a raw IP into `%APPDATA%`, and started it. JFrog notes that although
install scripts are deprecated, Visual Studio still honours `init.ps1` without a warning, and runs it
again every time the solution is opened with the Package Manager Console. `nuget-audit` scores that
shape CRITICAL (`dropper` in install context, plus a plaintext download). The inert canary is
`tests/fixtures/mal-init-jfrog-2023`.

MSBuild-targets abuse (inline tasks and `<Exec>` in `build/`) has also been reported publicly. We
could not reach a primary source for it during this scan, so it isn't cited here. The canaries cover
the shape either way.

## Takeaways

1. **`--vulnerable` passing says nothing about build-time code.** Advisories cover known CVEs, not
   what a package's `.targets` do on your build server.
2. **Treat build files as code.** A `<PackageReference>` imports MSBuild logic into every build and
   every IDE design-time build, and `buildTransitive/` reaches your consumers too.
3. **On NuGet, any network access from a build target or install script is unusual.** None of 2,758
   popular packages do it directly.
4. **Watch what is opaque.** 3.5% ship compiled task DLLs and 4.7% ship analyzers. They run inside the
   build and the IDE, and a text scan can only list them.
5. **Re-scan on version bumps.** The tool reads only the zip directory and text members, so
   `--packages-lock` in CI is cheap.

---

Run it yourself: `python nuget_audit.py <PackageId>` or `python nuget_audit.py --packages-lock packages.lock.json`.

*Findings are pattern matches warranting human review, not verdicts. No package in the scanned corpus
is accused of anything. Report suspected malicious packages via "Report package" on nuget.org.*
