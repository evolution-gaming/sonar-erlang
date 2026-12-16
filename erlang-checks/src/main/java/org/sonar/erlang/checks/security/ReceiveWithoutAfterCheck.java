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
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

/**
 * A receive without an after clause, or with after infinity, waits forever when the expected reply never
 * arrives, and the process hangs with its mailbox growing. Not in the default profile: process loops wait
 * forever on purpose.
 */
@Rule(key = "ReceiveWithoutAfter", priority = Priority.MINOR, tags = "pitfall")
@SqaleConstantRemediation("10min")
public class ReceiveWithoutAfterCheck extends SquidCheck<LexerlessGrammar> {

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.receiveExpression);
  }

  @Override
  public void visitNode(AstNode node) {
    // receive ... after T -> ... end has a direct "after" child; the after of a try does not belong here
    AstNode after = node.getFirstChild(ErlangGrammarImpl.afterKeyword);
    if (after == null || "infinity".equals(ErlangAst.atomValue(after.getNextSibling()))) {
      getContext().createLineViolation(this, "Add an \"after\" clause so that this receive cannot wait forever.", node);
    }
  }

}