/*
 * SonarQube Erlang Plugin
 * Copyright © 2012-2018 Tamas Kende <kende.tamas@gmail.com>
 * Copyright © 2018 Denes Hegedus (Cursor Insight Ltd.) <hegedenes@cursorinsight.com>
 * Copyright © 2020 Andris Raugulis <moo@arthepsy.eu>
 * Copyright © 2021 Daniils Petrovs <dpetrovs@evolution.com>
 * Copyright © 2026 MingMing Gui <ahqsgmm@gmail.com>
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

import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Evaluating or loading code at run time (erl_eval, file:eval/script, compile:forms, code:load_binary)
 * leads to code injection when the code can come from outside.
 */
@Rule(key = "DynamicCodeExecution", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {94, 95}, owaspTop10 = {"A3"})
public class DynamicCodeExecutionCheck extends AbstractCallCheck {

  private static final Map<String, Set<String>> FUNCTIONS = new HashMap<>();

  static {
    FUNCTIONS.put("erl_eval", set("expr", "exprs", "expr_list"));
    FUNCTIONS.put("file", set("eval", "path_eval", "script", "path_script"));
    FUNCTIONS.put("compile", set("forms"));
    FUNCTIONS.put("code", set("load_binary"));
  }

  private static Set<String> set(String... names) {
    return new HashSet<>(Arrays.asList(names));
  }

  @Override
  protected void visitCall(ErlangCall call) {
    Set<String> functions = call.module() == null ? null : FUNCTIONS.get(call.module());
    boolean dynamic = (functions != null && functions.contains(call.function()))
      || call.isBif("load_module", 2);
    if (dynamic) {
      report(call.node(), "Make sure the code evaluated or loaded by " + call.function()
        + " cannot be controlled from outside.");
    }
  }

}