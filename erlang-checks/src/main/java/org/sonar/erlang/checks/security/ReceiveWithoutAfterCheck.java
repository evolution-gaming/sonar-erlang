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
import com.sonar.sslr.api.Token;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

import java.util.List;

/**
 * A receive without an after clause, or with after infinity, waits forever when the expected reply never
 * arrives, and the process hangs with its mailbox growing. In the default profile, even though process loops
 * wait forever on purpose.
 */
@Rule(key = "ReceiveWithoutAfter", priority = Priority.MINOR, tags = "pitfall")
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MINOR)
@SqaleConstantRemediation("10min")
public class ReceiveWithoutAfterCheck extends SquidCheck<LexerlessGrammar> {

  private static final String NO_AFTER = "Add an \"after\" clause so that this receive cannot wait forever.";
  private static final String AFTER_INFINITY = "Replace \"after infinity\" with a finite timeout so that this"
    + " receive cannot wait forever.";

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.receiveExpression);
  }

  @Override
  public void visitNode(AstNode node) {
    // receive ... after T -> ... end has a direct "after" child; the after of a try does not belong here
    AstNode after = node.getFirstChild(ErlangGrammarImpl.afterKeyword);
    if (after == null) {
      getContext().createLineViolation(this, NO_AFTER, node);
    } else if (hasMessageClauses(after) && isInfinity(after.getNextSibling())) {
      getContext().createLineViolation(this, AFTER_INFINITY, node);
    }
  }

  /**
   * receive after infinity -> ok end has no message clause: it suspends the process forever on purpose, like
   * timer:sleep(infinity), and waits for no reply that could fail to arrive.
   */
  private static boolean hasMessageClauses(AstNode after) {
    AstNode previous = after.getPreviousSibling();
    return previous != null && !previous.is(ErlangGrammarImpl.receiveKeyword);
  }

  /** infinity, also in parentheses: after (infinity). A macro such as ?INFINITY is not resolved. */
  private static boolean isInfinity(AstNode timeout) {
    if (timeout == null) {
      return false;
    }
    List<Token> tokens = timeout.getTokens();
    int from = 0;
    int to = tokens.size();
    while (to - from > 2 && "(".equals(tokens.get(from).getOriginalValue())
      && ")".equals(tokens.get(to - 1).getOriginalValue())) {
      from++;
      to--;
    }
    return to - from == 1 && "infinity".equals(ErlangAst.atomValue(tokens.get(from).getOriginalValue()));
  }

}