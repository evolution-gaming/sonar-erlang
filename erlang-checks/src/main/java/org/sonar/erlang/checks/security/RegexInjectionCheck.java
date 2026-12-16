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

/**
 * A regular expression built from data can be changed by whoever controls the data, and a pattern such as
 * (a+)+$ makes re backtrack for a very long time (ReDoS).
 */
@Rule(key = "RegexInjection", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("10min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {1333, 625}, owaspTop10 = {"A3"})
public class RegexInjectionCheck extends AbstractCallCheck {

  private static final String MESSAGE = "Make sure this regular expression cannot be controlled by a user;"
    + " use a constant pattern or escape the input.";

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.isModule("re") || call.isReference()
      || TestFiles.isTestFile(getContext().getFile())) {
      return;
    }
    if (isCompiledFromData(call) || isMatchedWithBuiltPattern(call)) {
      report(call.node(), MESSAGE);
    }
  }

  /** re:compile is the source of every compiled pattern: any variable part counts. */
  private static boolean isCompiledFromData(ErlangCall call) {
    return call.is("re", "compile", 1, 2) && ErlangAst.containsVariable(call.argument(0));
  }

  /** A lone variable usually holds a pattern compiled by re:compile, which is checked there. */
  private static boolean isMatchedWithBuiltPattern(ErlangCall call) {
    return (call.is("re", "run", 2, 3) || call.is("re", "replace", 3, 4) || call.is("re", "split", 2, 3))
      && isBuiltFromData(call.argument(1));
  }

  /** A pattern assembled in place from a variable: "^" ++ Name, &lt;&lt;Prefix/binary, ".*"&gt;&gt;, f(Name). */
  static boolean isBuiltFromData(AstNode pattern) {
    return pattern != null && pattern.getTokens().size() > 1 && ErlangAst.containsVariable(pattern);
  }

}