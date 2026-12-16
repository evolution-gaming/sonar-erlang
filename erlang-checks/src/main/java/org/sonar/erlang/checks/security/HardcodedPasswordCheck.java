/*
 * SonarQube Erlang Plugin
 * Copyright © 2012-2018 Tamas Kende <kende.tamas@gmail.com>
 * Copyright © 2018 Denes Hegedus (Cursor Insight Ltd.) <hegedenes@cursorinsight.com>
 * Copyright © 2020 Andris Raugulis <moo@arthepsy.eu>
 * Copyright © 2021 Daniils Petrovs <dpetrovs@evolution.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.sonar.erlang.checks.security;

import com.sonar.sslr.api.AstNode;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.io.File;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Credentials written in the source end up in version control and in every build artifact.
 */
@Rule(key = "HardcodedPassword", priority = Priority.BLOCKER)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.BLOCKER)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {798, 259}, owaspTop10 = {"A7"})
public class HardcodedPasswordCheck extends AbstractKeyValueCheck {

  private static final Set<String> KEYS = new HashSet<>(Arrays.asList(
    "password", "passwd", "pwd", "secret", "client_secret", "api_key", "apikey", "secret_key",
    "secret_access_key", "auth_token", "access_token"));

  /** Masked values such as "******", "xxxx" or "...". */
  private static final Pattern MASK = Pattern.compile("\\*++|x++|X++|\\.{3,}+");

  /** Template values such as "<password>", "${DB_PASSWORD}", "{{secret}}" or "%DB_PASSWORD%". */
  private static final Pattern TEMPLATE = Pattern.compile("<[^>]*+>|\\$\\{[^}]*+}|\\{\\{[^}]*+}}|%\\w++%");

  /** Keys may also be strings or binaries: {"password", ...}, #{<<"api_key">> => ...}. */
  @Override
  protected String keyOf(AstNode keyNode) {
    return ErlangAst.isConstantString(keyNode) ? ErlangAst.stringContent(keyNode) : ErlangAst.atomValue(keyNode);
  }

  @Override
  protected void visitPair(AstNode pair, String key, AstNode value) {
    if (!isCredentialKey(key) || !ErlangAst.isNonEmptyConstantString(value)) {
      return;
    }
    String content = ErlangAst.stringContent(value);
    // {"SSL_PWD", <<"ssl_pwd">>} maps a field name to another name; the value is not a secret.
    if (!MASK.matcher(content).matches() && !TEMPLATE.matcher(content).matches() && !content.equalsIgnoreCase(key)
      && !isTestOrExampleFunction(ErlangAst.enclosingFunctionName(pair))
      && !isTestFile()) {
      report(pair, "Make sure this credential (" + key + ") is not a real secret; load it from configuration"
        + " or a secret store instead.");
    }
  }

  /**
   * A known credential key, in any case, alone or as the last '_'-separated part: password, 'Password',
   * db_password, aws_secret_access_key. password_hash or pwd_policy are not credentials.
   */
  static boolean isCredentialKey(String key) {
    String lower = key.toLowerCase(Locale.ROOT);
    if (KEYS.contains(lower)) {
      return true;
    }
    for (String candidate : KEYS) {
      if (lower.endsWith("_" + candidate)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Common Test suites (*_SUITE.erl), EUnit modules (*_tests.erl) and every module under a test/ directory
   * (rebar3 layout: *_testlib.erl, *_test_helpers.erl) carry dummy credentials on purpose.
   */
  private boolean isTestFile() {
    File file = getContext().getFile();
    return file != null && (isTestFileName(file.getName()) || isInTestDirectory(file.getPath()));
  }

  static boolean isTestFileName(String name) {
    return name.endsWith("_SUITE.erl") || name.endsWith("_tests.erl");
  }

  /**
   * Only the two directories nearest to the file count (test/foo_testlib.erl, test/props/prop_foo.erl), so a
   * checkout under some ancestor directory named "test" (or Maven's src/test/resources) does not exempt the
   * whole project.
   */
  static boolean isInTestDirectory(String path) {
    String[] parts = path.replace('\\', '/').split("/");
    int fileIndex = parts.length - 1;
    for (int i = Math.max(0, fileIndex - 2); i < fileIndex; i++) {
      if ("test".equals(parts[i])) {
        return true;
      }
    }
    return false;
  }

  /** Whole '_'-separated words that mark documentation helpers. */
  private static final Set<String> EXAMPLE_WORDS = new HashSet<>(Arrays.asList(
    "example", "examples", "sample", "samples"));

  /**
   * EUnit tests (foo_test, foo_test_) and API documentation helpers (connector_example, sample_response)
   * carry dummy credentials on purpose. The word must stand on its own: resample_config or
   * counterexample_db are not exempt.
   */
  static boolean isTestOrExampleFunction(String name) {
    if (name == null) {
      return false;
    }
    if (name.endsWith("_test") || name.endsWith("_test_")) {
      return true;
    }
    for (String word : name.split("_")) {
      if (EXAMPLE_WORDS.contains(word)) {
        return true;
      }
    }
    return false;
  }

}