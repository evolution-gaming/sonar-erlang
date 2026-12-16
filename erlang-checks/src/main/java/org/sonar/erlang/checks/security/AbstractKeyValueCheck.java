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

import java.util.List;

/**
 * Base class for checks on option pairs: {Key, Value} tuples (proplists) and Key => Value / Key := Value
 * map associations, where Key is an atom (subclasses may accept other keys, see {@link #keyOf(AstNode)}).
 */
public abstract class AbstractKeyValueCheck extends SquidCheck<LexerlessGrammar> {

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.tupleLiteral, ErlangGrammarImpl.mapCreateUpdate);
  }

  @Override
  public void visitNode(AstNode node) {
    List<AstNode> elements = node.getChildren(ErlangGrammarImpl.expression);
    if (elements.size() != 2) {
      return;
    }
    String key = keyOf(elements.get(0));
    if (key != null && !inPattern(node)) {
      visitPair(node, key, elements.get(1));
    }
  }

  /**
   * The key of a pair, or null when the pair must be skipped. Only atom keys by default: option lists of
   * ssl, ssh and friends always use atoms.
   */
  protected String keyOf(AstNode keyNode) {
    return ErlangAst.atomValue(keyNode);
  }

  /**
   * True when the node is matched rather than built: in a function or fun head, a case/receive/try/maybe
   * pattern, a catch pattern or a guard. Code such as #{verify := verify_none} in a clause head only tests
   * an option, it does not set it.
   */
  static boolean inPattern(AstNode node) {
    for (AstNode current = node.getParent(); current != null; current = current.getParent()) {
      if (current.is(ErlangGrammarImpl.statements, ErlangGrammarImpl.clauseBody)) {
        return false;
      }
      // guardSequence covers clause guards (when ...) and if-branch guards
      if (current.is(ErlangGrammarImpl.pattern, ErlangGrammarImpl.funcDecl, ErlangGrammarImpl.catchPattern,
        ErlangGrammarImpl.guardSequenceStart, ErlangGrammarImpl.guardSequence)) {
        return true;
      }
      if (current.is(ErlangGrammarImpl.arguments) && current.getParent() != null
        && current.getParent().is(ErlangGrammarImpl.functionDeclarationNoName)) {
        return true;
      }
    }
    return false;
  }

  protected abstract void visitPair(AstNode pair, String key, AstNode value);

  protected void report(AstNode node, String message) {
    getContext().createLineViolation(this, message, node);
  }

}