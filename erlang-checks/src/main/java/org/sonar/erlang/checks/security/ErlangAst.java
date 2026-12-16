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

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Helpers to read Erlang literals (atoms, strings, tuples, lists) from the AST.
 */
public final class ErlangAst {

  private static final Pattern UNQUOTED_ATOM =
    Pattern.compile("[a-z\\u00DF-\\u00F6\\u00F8-\\u00FF][a-zA-Z0-9_@\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u00FF]*+");

  private static final Pattern VARIABLE =
    Pattern.compile("[A-Z_\\u00C0-\\u00D6\\u00D8-\\u00DE][a-zA-Z0-9_@\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u00FF]*+");

  /** Tokens that may appear around string parts in a constant string or binary: "a" "b", <<"a"/utf8>>. */
  private static final Set<String> STRING_PUNCTUATION =
    new HashSet<>(Arrays.asList("<<", ">>", ",", "/", ":", "utf8", "utf16", "utf32", "binary"));

  private ErlangAst() {
  }

  /**
   * The value of an atom when the node is a single atom token (quotes removed), otherwise null.
   */
  public static String atomValue(AstNode node) {
    if (node == null) {
      return null;
    }
    List<Token> tokens = node.getTokens();
    return tokens.size() == 1 ? atomValue(tokens.get(0).getOriginalValue()) : null;
  }

  public static String atomValue(String text) {
    if (text.length() >= 2 && text.charAt(0) == '\'' && text.charAt(text.length() - 1) == '\'') {
      return text.substring(1, text.length() - 1);
    }
    return UNQUOTED_ATOM.matcher(text).matches() ? text : null;
  }

  /**
   * True when the node only consists of string literals, e.g. "ls", "a" "b", <<"x">>, <<"x"/utf8>> or ~"x".
   */
  public static boolean isConstantString(AstNode node) {
    if (node == null) {
      return false;
    }
    boolean hasString = false;
    for (Token token : node.getTokens()) {
      String value = token.getOriginalValue();
      if (isStringToken(value)) {
        hasString = true;
      } else if (!STRING_PUNCTUATION.contains(value)) {
        return false;
      }
    }
    return hasString;
  }

  /**
   * True when the node is a constant string with at least one character.
   */
  public static boolean isNonEmptyConstantString(AstNode node) {
    if (!isConstantString(node)) {
      return false;
    }
    for (Token token : node.getTokens()) {
      String value = token.getOriginalValue();
      if (isStringToken(value) && !"\"\"".equals(value) && !"~\"\"".equals(value)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The text of a constant string without quotes, sigil prefixes or binary brackets: &lt;&lt;"a", "b"&gt;&gt; gives "ab".
   */
  public static String stringContent(AstNode node) {
    StringBuilder text = new StringBuilder();
    if (node == null) {
      return "";
    }
    for (Token token : node.getTokens()) {
      String value = token.getOriginalValue();
      if (isStringToken(value)) {
        int start = value.indexOf('"');
        int end = value.lastIndexOf('"');
        if (end > start) {
          text.append(value, start + 1, end);
        }
      }
    }
    return text.toString();
  }

  private static boolean isStringToken(String value) {
    return value.startsWith("\"") || (value.startsWith("~") && value.contains("\""));
  }

  /**
   * The name of the named function whose clause contains the node (funs count as part of their enclosing
   * function), or null outside a function clause, e.g. in attributes and record definitions.
   */
  public static String enclosingFunctionName(AstNode node) {
    for (AstNode current = node; current != null; current = current.getParent()) {
      if (current.is(ErlangGrammarImpl.functionClause)) {
        AstNode decl = current.getFirstDescendant(ErlangGrammarImpl.funcDecl);
        if (decl == null || decl.getFirstChild() == null) {
          return null;
        }
        return atomValue(decl.getFirstChild().getTokenOriginalValue());
      }
    }
    return null;
  }

  /**
   * Skips the wrapper nodes that the grammar keeps around a single primary expression.
   */
  public static AstNode unwrap(AstNode node) {
    AstNode current = node;
    while (current != null && current.is(ErlangGrammarImpl.expression, ErlangGrammarImpl.primaryExpression)
      && current.getNumberOfChildren() == 1) {
      current = current.getFirstChild();
    }
    return current;
  }

  /**
   * The elements of a tuple literal, or an empty list when the node is not a tuple literal.
   */
  public static List<AstNode> tupleElements(AstNode node) {
    AstNode tuple = unwrap(node);
    if (tuple != null && tuple.is(ErlangGrammarImpl.tupleLiteral)) {
      return tuple.getChildren(ErlangGrammarImpl.expression);
    }
    return Collections.emptyList();
  }

  public static boolean isListLiteral(AstNode node) {
    AstNode list = unwrap(node);
    return list != null && list.is(ErlangGrammarImpl.listLiteral);
  }

  /**
   * The elements of a list literal, [a, b] or [a | T] (the tail included), or an empty list when the node is
   * not a list literal. A list comprehension has no known elements and also gives an empty list.
   */
  public static List<AstNode> listElements(AstNode node) {
    AstNode list = unwrap(node);
    if (list != null && list.is(ErlangGrammarImpl.listLiteral) && !list.hasDirectChildren(ErlangGrammarImpl.listcomp)) {
      return list.getChildren(ErlangGrammarImpl.expression);
    }
    return Collections.emptyList();
  }

  /**
   * True when one of the tokens of the node is one of the given atoms.
   */
  public static boolean containsAtom(AstNode node, Collection<String> atoms) {
    if (node == null) {
      return false;
    }
    for (Token token : node.getTokens()) {
      String atom = atomValue(token.getOriginalValue());
      if (atom != null && atoms.contains(atom)) {
        return true;
      }
    }
    return false;
  }

  /**
   * True for a variable name such as Name or _Name; false for the anonymous variable _.
   */
  public static boolean isVariable(String text) {
    return !"_".equals(text) && VARIABLE.matcher(text).matches();
  }

  /**
   * True when the node uses a variable. Macro names (?MODULE, ?PREFIX) are not variables.
   */
  public static boolean containsVariable(AstNode node) {
    if (node == null) {
      return false;
    }
    String previous = "";
    for (Token token : node.getTokens()) {
      String value = token.getOriginalValue();
      if (!"?".equals(previous) && !"??".equals(previous) && isVariable(value)) {
        return true;
      }
      previous = value;
    }
    return false;
  }

}