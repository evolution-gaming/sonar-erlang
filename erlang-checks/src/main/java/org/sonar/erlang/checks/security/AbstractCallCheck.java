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
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

/**
 * Base class for checks on function calls and function references (fun m:f/1).
 */
public abstract class AbstractCallCheck extends SquidCheck<LexerlessGrammar> {

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.callExpression, ErlangGrammarImpl.funExpression);
  }

  @Override
  public void visitNode(AstNode node) {
    ErlangCall call = node.is(ErlangGrammarImpl.callExpression)
      ? ErlangCall.fromCall(node)
      : ErlangCall.fromFunReference(node);
    if (call != null) {
      visitCall(call);
    }
  }

  protected abstract void visitCall(ErlangCall call);

  protected void report(AstNode node, String message) {
    getContext().createLineViolation(this, message, node);
  }

}