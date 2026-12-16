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

### Upgrade notes

Projects that use the built-in `Sonar way` profile will see new security hotspots and issues after the
upgrade. Issues of the rules removed from the profile are closed at the next analysis. To keep one of those
rules, activate it in a custom quality profile that extends `Sonar way`.
