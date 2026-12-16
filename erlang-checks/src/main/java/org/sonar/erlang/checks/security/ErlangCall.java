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
import org.sonar.erlang.parser.ErlangGrammarImpl;

import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A function call (m:f(A, B), f(A)) or a function reference (fun m:f/2, fun f/1) with an atom as name.
 */
public final class ErlangCall {

  private static final Pattern NUMBER = Pattern.compile("[0-9]++");

  private final AstNode node;
  private final boolean qualified;
  private final String module;
  private final String function;
  private final List<AstNode> arguments;
  private final int arity;
  private final boolean reference;

  private ErlangCall(AstNode node, boolean qualified, String module, String function, List<AstNode> arguments,
    int arity, boolean reference) {
    this.node = node;
    this.qualified = qualified;
    this.module = module;
    this.function = function;
    this.arguments = arguments;
    this.arity = arity;
    this.reference = reference;
  }

  /**
   * Reads a callExpression node. Returns null when the function name is not an atom (F(X), ?F(X), M:?F(X)).
   */
  public static ErlangCall fromCall(AstNode callExpression) {
    AstNode args = callExpression.getFirstChild(ErlangGrammarImpl.arguments);
    AstNode name = callExpression.getFirstChild(ErlangGrammarImpl.callExpressionSecondMember);
    String function = ErlangAst.atomValue(name);
    if (args == null || function == null) {
      return null;
    }
    boolean qualified = callExpression.hasDirectChildren(ErlangGrammarImpl.colon);
    String module = null;
    if (qualified) {
      module = ErlangAst.atomValue(callExpression.getFirstChild(ErlangGrammarImpl.callExpressionFirstMember));
    }
    List<AstNode> arguments = args.getChildren(ErlangGrammarImpl.expression);
    return new ErlangCall(callExpression, qualified, module, function, arguments, arguments.size(), false);
  }

  /**
   * Reads a funExpression node of the form fun f/1 or fun m:f/1. Returns null for anything else.
   */
  public static ErlangCall fromFunReference(AstNode funExpression) {
    List<Token> tokens = funExpression.getTokens();
    int size = tokens.size();
    if ((size != 4 && size != 6) || !"fun".equals(value(tokens, 0)) || !"/".equals(value(tokens, size - 2))
      || !NUMBER.matcher(value(tokens, size - 1)).matches()) {
      return null;
    }
    String function = ErlangAst.atomValue(value(tokens, size - 3));
    if (function == null) {
      return null;
    }
    boolean qualified = size == 6;
    String module = null;
    if (qualified) {
      module = ErlangAst.atomValue(value(tokens, 1));
      if (module == null || !":".equals(value(tokens, 2))) {
        return null;
      }
    }
    int arity = Integer.parseInt(value(tokens, size - 1));
    return new ErlangCall(funExpression, qualified, module, function, Collections.<AstNode>emptyList(), arity, true);
  }

  private static String value(List<Token> tokens, int index) {
    return tokens.get(index).getOriginalValue();
  }

  /**
   * A call to an auto-imported or erlang module BIF: f(...) or erlang:f(...).
   */
  public boolean isBif(String name, int... arities) {
    return (!qualified || "erlang".equals(module)) && matches(name, arities);
  }

  /**
   * A remote call mod:name(...) with one of the given arities (any arity when none is given).
   */
  public boolean is(String mod, String name, int... arities) {
    return qualified && mod.equals(module) && matches(name, arities);
  }

  public boolean isModule(String mod) {
    return qualified && mod.equals(module);
  }

  private boolean matches(String name, int... arities) {
    if (!name.equals(function)) {
      return false;
    }
    if (arities.length == 0) {
      return true;
    }
    for (int candidate : arities) {
      if (candidate == arity) {
        return true;
      }
    }
    return false;
  }

  public AstNode node() {
    return node;
  }

  public String module() {
    return module;
  }

  public String function() {
    return function;
  }

  public int arity() {
    return arity;
  }

  /**
   * True for fun m:f/1: the arguments are not known.
   */
  public boolean isReference() {
    return reference;
  }

  /**
   * The argument at the given position, or null (also for function references).
   */
  public AstNode argument(int index) {
    return index < arguments.size() ? arguments.get(index) : null;
  }

  public AstNode lastArgument() {
    return arguments.isEmpty() ? null : arguments.get(arguments.size() - 1);
  }

}