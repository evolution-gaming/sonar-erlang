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
package org.sonar.erlang.checks;

import com.sonar.sslr.api.AstNode;
import com.sonar.sslr.api.Token;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.security.ErlangAst;
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

import java.util.List;

/**
 * -feature(maybe_expr, enable). is only needed on OTP 25 and 26: since OTP 27 the maybe expression is enabled
 * by default. In the default profile, even though code that still supports OTP 25/26 needs the attribute.
 */
@Rule(key = "ObsoleteMaybeFeature", priority = Priority.INFO, tags = "obsolete")
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.INFO)
@SqaleConstantRemediation("2min")
public class ObsoleteMaybeFeatureCheck extends SquidCheck<LexerlessGrammar> {

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.anyAttr);
  }

  @Override
  public void visitNode(AstNode node) {
    if (isMaybeFeature(node) && !inOtpReleaseBlock(node)) {
      getContext().createLineViolation(this, "Remove this attribute if the code only targets OTP 27 or later,"
        + " where the maybe expression is enabled by default.", node);
    }
  }

  /** -feature(maybe_expr, enable). token by token: - feature ( maybe_expr , enable ) . */
  private static boolean isMaybeFeature(AstNode node) {
    List<Token> tokens = node.getTokens();
    return tokens.size() == 8 && "feature".equals(atom(tokens, 1)) && "maybe_expr".equals(atom(tokens, 3))
      && "enable".equals(atom(tokens, 5));
  }

  private static String atom(List<Token> tokens, int index) {
    return ErlangAst.atomValue(tokens.get(index).getOriginalValue());
  }

  /**
   * Inside a conditional block whose -if, -ifdef, -ifndef or -elif names the OTP_RELEASE macro, at any depth
   * (-if(?OTP_RELEASE &lt; 27). ... -endif.), the attribute is release-specific and is left alone, whatever the
   * comparison. Other conditions, such as -ifdef(LEGACY)., or macros that only contain the name, such as
   * ?MY_OTP_RELEASE, say nothing about the release.
   */
  private static boolean inOtpReleaseBlock(AstNode node) {
    for (AstNode block = node.getFirstAncestor(ErlangGrammarImpl.flowControlAttr); block != null;
      block = block.getFirstAncestor(ErlangGrammarImpl.flowControlAttr)) {
      if (mentionsOtpRelease(block)) {
        return true;
      }
    }
    return false;
  }

  private static boolean mentionsOtpRelease(AstNode block) {
    for (AstNode condition : block.getChildren(ErlangGrammarImpl.ifdefAttr, ErlangGrammarImpl.ifndefAttr,
      ErlangGrammarImpl.ifAttr, ErlangGrammarImpl.elifAttr)) {
      for (Token token : condition.getTokens()) {
        if (isOtpReleaseName(token.getOriginalValue())) {
          return true;
        }
      }
    }
    return false;
  }

  /** OTP_RELEASE (as in -ifdef(OTP_RELEASE).) or ?OTP_RELEASE, whether or not the lexer splits off the "?". */
  static boolean isOtpReleaseName(String value) {
    String name = value.startsWith("?") ? value.substring(1).trim() : value;
    return "OTP_RELEASE".equals(name);
  }

}