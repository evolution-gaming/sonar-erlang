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
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

import javax.annotation.Nullable;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A gen_server or gen_statem writes its whole state to crash reports and to sys:get_status/1 output. When a
 * record of the module has a credential field, format_status/1 (or the older /2) should hide it.
 */
@Rule(key = "MissingFormatStatus", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {532}, owaspTop10 = {"A9"})
public class MissingFormatStatusCheck extends SquidCheck<LexerlessGrammar> {

  private static final Set<String> BEHAVIOURS = new HashSet<>(Arrays.asList("gen_server", "gen_statem"));
  private static final Set<String> OPENERS = new HashSet<>(Arrays.asList("(", "[", "{", "<<"));
  private static final Set<String> CLOSERS = new HashSet<>(Arrays.asList(")", "]", "}", ">>"));
  private static final Pattern PIECE = Pattern.compile("<<|>>|::|=>|:=|[(){}\\[\\],=|]|[^(){}\\[\\],=|<>:\\s]++|[<>:]");

  @Override
  public void visitFile(@Nullable AstNode astNode) {
    if (astNode == null || TestFiles.isTestFile(getContext().getFile()) || !isOtpServer(astNode)
      || definesFormatStatus(astNode)) {
      return;
    }
    for (AstNode recordNode : astNode.getDescendants(ErlangGrammarImpl.recordAttr)) {
      String field = credentialField(recordNode);
      if (field != null) {
        getContext().createLineViolation(this, "Implement format_status/1 so that the \"" + field + "\" field"
          + " of this record is not written to crash reports and sys:get_status/1 output.", recordNode);
      }
    }
  }

  /** -behaviour(gen_server). or the American spelling -behavior(gen_statem). */
  private static boolean isOtpServer(AstNode file) {
    for (AstNode attr : file.getDescendants(ErlangGrammarImpl.behaviourAttr, ErlangGrammarImpl.anyAttr)) {
      List<Token> tokens = attr.getTokens();
      boolean behaviour = attr.is(ErlangGrammarImpl.behaviourAttr) || "behavior".equals(atom(tokens, 1));
      if (behaviour && BEHAVIOURS.contains(atom(tokens, 3))) {
        return true;
      }
    }
    return false;
  }

  private static boolean definesFormatStatus(AstNode file) {
    for (AstNode decl : file.getDescendants(ErlangGrammarImpl.funcDecl)) {
      // funcDecl also appears in -define(NAME(Args), ...): only function clause heads count
      AstNode parent = decl.getParent();
      if (parent != null && parent.is(ErlangGrammarImpl.clauseHead)
        && "format_status".equals(ErlangAst.atomValue(decl.getFirstChild()))) {
        return true;
      }
    }
    return false;
  }

  /**
   * The first field name of the record that is a credential key, or null. Field names are atoms right after
   * the opening brace or a comma at the nesting depth of that brace, e.g. user and api_key in
   * -record(state, {user, api_key :: binary()}).
   */
  static String credentialField(AstNode recordNode) {
    int depth = 0;
    int fieldDepth = -1;
    String previous = "";
    for (String value : pieces(recordNode.getTokens())) {
      if (OPENERS.contains(value)) {
        depth++;
        if (fieldDepth < 0 && "{".equals(value)) {
          fieldDepth = depth;
        }
      } else if (CLOSERS.contains(value)) {
        depth--;
      } else if (depth == fieldDepth && ("{".equals(previous) || ",".equals(previous))) {
        String field = ErlangAst.atomValue(value);
        if (field != null && HardcodedPasswordCheck.isCredentialKey(field)) {
          return field;
        }
      }
      previous = value;
    }
    return null;
  }

  /**
   * The record body is scanned as coarse attribute tokens ("{user," is one token), so each token is split
   * again into brackets, commas, "=", "::" and words. Strings, quoted atoms and char literals stay whole.
   */
  static List<String> pieces(List<Token> tokens) {
    List<String> result = new ArrayList<>();
    for (Token token : tokens) {
      String value = token.getOriginalValue();
      if (value.startsWith("'") || value.startsWith("\"") || value.startsWith("$")) {
        result.add(value);
        continue;
      }
      Matcher matcher = PIECE.matcher(value);
      while (matcher.find()) {
        result.add(matcher.group());
      }
    }
    return result;
  }

  private static String atom(List<Token> tokens, int index) {
    return index < tokens.size() ? ErlangAst.atomValue(tokens.get(index).getOriginalValue()) : null;
  }

}