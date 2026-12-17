# Changelog

## 1.7.0 (unreleased)

### Added

- Parser support for Erlang/OTP 25–29 syntax: `maybe` expressions, digit separators, triple-quoted strings
  and sigils, `-if`/`-elif`, expressions in custom attributes, zip and strict generators, EEP-78
  comprehensions, EEP-79 native records and `-nominal`, plus macro idioms used in EMQX such as `#?TAB.field`
- 18 security rules with CWE and OWASP Top 10 metadata, reported as vulnerabilities or security hotspots:
  `AtomExhaustion`, `DynamicCodeExecution`, `HardcodedCookie`, `HardcodedPassword`, `InsecureRandom`,
  `MissingFormatStatus`, `OsCommandExecution`, `PathTraversal`, `PublicNamedEtsTable`, `RegexInjection`,
  `SshDaemon`, `TimingUnsafeCompare`, `TlsVerifyNone`, `UnsafeBinaryToTerm`, `WeakCipherAlgorithm`,
  `WeakHashAlgorithm`, `WeakTlsVersion` and `XmerlXxe`
- 3 pitfall and obsolete-syntax rules: `InfiniteTimeoutCall`, `ReceiveWithoutAfter` and `ObsoleteMaybeFeature`

### Changed

- The built-in `Sonar way` profile has 116 rules instead of 100:
  - Added: the 18 security rules, the 3 pitfall and obsolete-syntax rules, `ParsingError` and
    `NoSpaceAfterBeforeBrackets`
  - Removed: `IndentionSize`, `BlockSeparatorCharacter`, `ExportOneFunctionPerLine`,
    `FunctionDefAndClausesSeparation`, `SpaceAfterBeforeOperators`, `IsTailRecursive` and `MethodHasSpecs`.
    These rules are still available and can be activated in a custom quality profile.
- `DoNotUseEmptyFlowControl` also checks `-if` and `-elif` blocks

### Fixed

- `IndentionSize`, `MultipleBlankLines` and `NoEmacsStyleLeadingCommas` no longer report false positives
  inside or right after multiline string literals
- `IsTailRecursive`, `MethodHasSpecs`, `BranchesOfRecursion` and the AST scanner no longer fail on header
  files and other files without `-module`
- Cover data import no longer leaks native memory when it reads compressed terms
- The Xref importer reads the output of current `rebar3 xref`, where each warning starts with a
  `file:line: ` prefix (optionally after `===> `, or with a path but no line). Before, these lines were
  skipped, so no Xref issues were imported. Issues are now placed on the reported line when it starts a
  clause of the reported function, and on the file otherwise. Warnings whose path is not a project file
  (another app, a dependency under `_build/`) are skipped. Lines in the old format without a prefix are
  still imported as before, on the file found from the module name.
- Xref issue messages start at `Warning:` and no longer include the file and line prefix
- The Elvis importer recognises the rule names of current elvis_core releases: `max_line_length`,
  `operator_spaces`, `no_deep_nesting`, `no_god_modules`, `no_invalid_dynamic_calls`,
  `no_used_ignored_variables` (and `used_ignored_variable`), `macro_naming_convention` (and `macro_names`).
  Before, findings reported under these names were skipped.
- Elvis findings without a usable line, such as module-level findings that Elvis reports on line -1
  (`no_god_modules`) or a line past the end of the file, are reported on the file. Before, such a row made
  the Elvis sensor fail.
- Elvis rows are matched to project files by path, so files that share a name (for example in umbrella
  apps) no longer make the Elvis sensor fail. A bare file name that matches several files is skipped.

### Upgrade notes

- Projects that use the built-in `Sonar way` profile will see new security hotspots and issues after the
  upgrade. Issues of the rules removed from the profile are closed at the next analysis. To keep one of
  those rules, activate it in a custom quality profile that extends `Sonar way`.
- Projects that use the Xref report will see more Xref issues after upgrading, because lines that were
  skipped before are now imported
- For a function defined in a `.hrl` file, rebar3 reports the `.erl` path together with the line in the
  `.hrl` file. Such issues are placed on the `.erl` file without a line.
- Run Elvis from the project base directory: report paths are matched relative to it, so a report made
  inside an umbrella app (`apps/b`) can match a root file of the same relative path.
- `is undefined function` warnings name the called module; when that module is not part of the project,
  no issue is created (unchanged behaviour)
