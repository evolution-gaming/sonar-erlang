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

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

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

  /** Calls that only turn their arguments into a string or binary; the pattern is still built in place. */
  private static final Set<String> CONVERSIONS = new HashSet<>(Arrays.asList(
    "erlang:iolist_to_binary", "erlang:list_to_binary", "erlang:binary_to_list", "erlang:iolist_to_iovec",
    "unicode:characters_to_binary", "unicode:characters_to_list",
    "lists:flatten", "lists:append", "lists:concat"));

  /**
   * Two-argument calls that join their arguments: string:concat("^", Name), lists:append(Name, "$"),
   * lists:join("|", Names).
   */
  private static final Set<String> JOINS = new HashSet<>(Arrays.asList(
    "lists:append", "lists:join", "string:concat", "string:join"));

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

  /**
   * A pattern assembled in place from a variable: "^" ++ Name, &lt;&lt;Prefix/binary, ".*"&gt;&gt;, ["^", Name] or a
   * joining call such as string:concat("^", Name), also when a conversion call such as iolist_to_binary/1 wraps it.
   * A single-element wrap ([Name], &lt;&lt;Name/binary&gt;&gt;) is not a concatenation. Other calls are not
   * followed: a pattern read from a map, a record, a tuple, a list or persistent_term (maps:get(re, Cfg),
   * lists:nth(I, [MP1, MP2]), State#state.mp) usually holds a compiled pattern and is not reported.
   */
  static boolean isBuiltFromData(AstNode pattern) {
    if (pattern == null) {
      return false;
    }
    if (pattern.is(ErlangGrammarImpl.callExpression)) {
      return isBuiltByCall(pattern);
    }
    if (isComprehension(pattern)) {
      // A comprehension maps a list, so it is not followed into its body or qualifiers.
      return false;
    }
    if (isConcatenation(pattern) && ErlangAst.containsVariable(pattern)) {
      return true;
    }
    for (AstNode child : pattern.getChildren()) {
      if (isBuiltFromData(child)) {
        return true;
      }
    }
    return false;
  }

  /**
   * A conversion call only turns its arguments into a string or binary, so it is followed into them. A
   * two-argument join such as string:join(Parts, "|") builds the pattern from both arguments, so any variable in
   * them counts. Other calls are not followed.
   */
  private static boolean isBuiltByCall(AstNode callExpression) {
    ErlangCall call = ErlangCall.fromCall(callExpression);
    if (call == null) {
      return false;
    }
    // An unqualified call such as iolist_to_binary(...) is taken as the auto-imported erlang BIF.
    boolean autoImported = !callExpression.hasDirectChildren(ErlangGrammarImpl.colon);
    String module = autoImported ? "erlang" : call.module();
    if (module == null) {
      return false;
    }
    String name = module + ":" + call.function();
    AstNode arguments = callExpression.getFirstChild(ErlangGrammarImpl.arguments);
    if (call.arity() == 2 && JOINS.contains(name)) {
      return ErlangAst.containsVariable(arguments);
    }
    return CONVERSIONS.contains(name) && isBuiltFromData(arguments);
  }

  /** A list or binary comprehension: [C || C &lt;- Name] or &lt;&lt; &lt;&lt;C&gt;&gt; || &lt;&lt;C&gt;&gt; &lt;= Bin &gt;&gt;. */
  private static boolean isComprehension(AstNode node) {
    return (node.is(ErlangGrammarImpl.listLiteral) || node.is(ErlangGrammarImpl.binaryLiteral))
      && node.hasDirectChildren(ErlangGrammarImpl.listcomp);
  }

  /**
   * "^" ++ Name, or a binary or list literal with two elements or more (a tail counts as one). A literal with a
   * single element only wraps it, so it does not build a pattern by itself. Comprehensions are handled before.
   */
  private static boolean isConcatenation(AstNode node) {
    if (node.is(ErlangGrammarImpl.binaryLiteral)) {
      return node.getChildren(ErlangGrammarImpl.binaryElement).size() > 1;
    }
    if (node.is(ErlangGrammarImpl.listLiteral)) {
      return node.getChildren(ErlangGrammarImpl.expression).size() > 1;
    }
    return node.is(ErlangGrammarImpl.listOperationExpression) && node.hasDirectChildren(ErlangGrammarImpl.plusplus);
  }

}