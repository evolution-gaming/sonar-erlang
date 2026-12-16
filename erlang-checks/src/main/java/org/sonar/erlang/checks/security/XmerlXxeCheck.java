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

import java.util.List;

/**
 * xmerl_scan resolves entities unless told otherwise on older releases, which allows XML external entity
 * (XXE) attacks and entity expansion (billion laughs) on untrusted documents.
 */
@Rule(key = "XmerlXxe", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {611, 776}, owaspTop10 = {"A5"})
public class XmerlXxeCheck extends AbstractCallCheck {

  private static final String MESSAGE = "Make sure this XML parser cannot resolve external entities:"
    + " pass {allow_entities, false} and a restrictive fetch_fun.";

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.is("xmerl_scan", "string") && !call.is("xmerl_scan", "file")) {
      return;
    }
    // without options the defaults resolve entities; with options, only a literal list is judged
    if (call.arity() == 1 || (call.arity() == 2 && isUnsafe(call.argument(1)))) {
      report(call.node(), MESSAGE);
    }
  }

  /**
   * True for a literal option list with {allow_entities, true}, or without allow_entities and fetch_fun.
   * Options in a variable are not known and are not reported.
   */
  private static boolean isUnsafe(AstNode options) {
    if (options == null || !ErlangAst.isListLiteral(options)) {
      return false;
    }
    boolean restricted = false;
    for (AstNode option : ErlangAst.listElements(options)) {
      List<AstNode> pair = ErlangAst.tupleElements(option);
      String key = pair.size() == 2 ? ErlangAst.atomValue(pair.get(0)) : null;
      if ("allow_entities".equals(key)) {
        if ("true".equals(ErlangAst.atomValue(pair.get(1)))) {
          return true;
        }
        restricted = true;
      } else if ("fetch_fun".equals(key)) {
        restricted = true;
      }
    }
    return !restricted;
  }

}