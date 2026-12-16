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

import com.sonar.sslr.api.AstNode;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

/**
 * The distribution cookie is the only secret that protects a node: whoever knows it can run any code on it.
 */
@Rule(key = "HardcodedCookie", priority = Priority.BLOCKER)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.BLOCKER)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "VULNERABILITY", cwe = {798, 321}, owaspTop10 = {"A7"})
public class HardcodedCookieCheck extends AbstractCallCheck {

  @Override
  protected void visitCall(ErlangCall call) {
    // erlang:set_cookie/1,2 is not auto-imported: an unqualified set_cookie(...) is a local function.
    if (!call.is("erlang", "set_cookie", 1, 2) && !call.is("auth", "set_cookie", 1, 2)) {
      return;
    }
    AstNode cookie = call.lastArgument();
    if (cookie != null && isHardcoded(cookie)) {
      report(call.node(), "Do not hard-code the distribution cookie; read it from a protected file"
        + " or the environment.");
    }
  }

  /**
   * An atom, a string, or a string turned into an atom: list_to_atom("..."), binary_to_atom(&lt;&lt;"..."&gt;&gt;[, Enc]).
   */
  private static boolean isHardcoded(AstNode cookie) {
    if (ErlangAst.atomValue(cookie) != null || ErlangAst.isConstantString(cookie)) {
      return true;
    }
    AstNode callNode = wholeCall(cookie);
    ErlangCall conversion = callNode == null ? null : ErlangCall.fromCall(callNode);
    return conversion != null
      && (conversion.isBif("list_to_atom", 1) || conversion.isBif("binary_to_atom", 1, 2))
      && ErlangAst.isConstantString(conversion.argument(0));
  }

  /**
   * The call expression that makes up the whole node, or null when the node is something else.
   */
  private static AstNode wholeCall(AstNode node) {
    AstNode callNode = node.is(ErlangGrammarImpl.callExpression)
      ? node : node.getFirstDescendant(ErlangGrammarImpl.callExpression);
    if (callNode == null || callNode.getTokens().size() != node.getTokens().size()) {
      return null;
    }
    return callNode;
  }

}