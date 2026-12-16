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

import java.util.Arrays;
import java.util.HashSet;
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

  /** Masked or template values such as "******", "<password>", "${DB_PASSWORD}" or "{{secret}}". */
  private static final Pattern PLACEHOLDER = Pattern.compile(
    "\\*++|x++|X++|\\.{3,}+|<[^>]*+>|\\$\\{[^}]*+\\}|\\{\\{[^}]*+\\}\\}|%[A-Za-z0-9_]++%");

  @Override
  protected void visitPair(AstNode pair, String key, AstNode value) {
    if (KEYS.contains(key) && ErlangAst.isNonEmptyConstantString(value)
      && !PLACEHOLDER.matcher(ErlangAst.stringContent(value)).matches()
      && !isTestOrExampleFunction(ErlangAst.enclosingFunctionName(pair))) {
      report(pair, "Make sure this credential (" + key + ") is not a real secret; load it from configuration"
        + " or a secret store instead.");
    }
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