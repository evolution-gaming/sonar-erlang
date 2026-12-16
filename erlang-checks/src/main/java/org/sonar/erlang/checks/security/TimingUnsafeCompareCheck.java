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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Equality operators (=:=, ==, =/=, /=) stop at the first differing byte, so comparing a MAC, a signature or a
 * password hash with them leaks how much of a forged value is right. crypto:hash_equals/2 (OTP 25+) takes
 * constant time.
 */
@Rule(key = "TimingUnsafeCompare", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("10min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {208}, owaspTop10 = {"A2"})
public class TimingUnsafeCompareCheck extends SquidCheck<LexerlessGrammar> {

  private static final String MESSAGE = "Make sure this secret value is compared with crypto:hash_equals/2;"
    + " equality operators leak timing information.";

  /** Whole words of a variable name that mark a MAC, a signature or a digest: ExpectedMac, sig, HashedPwd. */
  private static final Set<String> SECRET_WORDS = new HashSet<>(Arrays.asList(
    "mac", "hmac", "signature", "sig", "digest", "hash", "hashed"));

  /** Words that make the name describe a MAC rather than hold one: MACSize, SigAlg, HashMethod. */
  private static final Set<String> METADATA_WORDS = new HashSet<>(Arrays.asList(
    "size", "len", "length", "type", "alg", "algo", "algorithm", "method", "mode", "name", "format", "version",
    "opts", "options", "id", "kind", "fun", "module", "count"));

  /** crypto functions that return a MAC or a digest, with their arities. */
  private static final String[][] CRYPTO_FUNCTIONS = {
    {"mac", "3", "4"}, {"macN", "4", "5"}, {"mac_final", "1"}, {"mac_finalN", "2"}, {"hmac", "3", "4"},
    {"hmac_final", "1"}, {"hmac_final_n", "2"}, {"hash", "2"}, {"hash_final", "1"}};

  /** Splits ExpectedHMACValue or expected_mac into words. */
  private static final Pattern WORD_BOUNDARY = Pattern.compile("_|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])");

  @Override
  public void init() {
    subscribeTo(ErlangGrammarImpl.equalityExpression);
  }

  @Override
  public void visitNode(AstNode node) {
    if (TestFiles.isTestFile(getContext().getFile())) {
      return;
    }
    List<AstNode> children = node.getChildren();
    // relationalExpression, operator, relationalExpression, ...
    for (int i = 1; i + 1 < children.size(); i += 2) {
      AstNode left = children.get(i - 1);
      AstNode right = children.get(i + 1);
      if ((isSecret(left) && isComputed(right)) || (isSecret(right) && isComputed(left))) {
        getContext().createLineViolation(this, MESSAGE, node);
        return;
      }
    }
  }

  /**
   * A variable named like a MAC or a digest, or an expression that calls crypto:mac/hmac/hash.
   */
  static boolean isSecret(AstNode operand) {
    List<Token> tokens = operand.getTokens();
    if (tokens.size() == 1) {
      return isSecretName(tokens.get(0).getOriginalValue());
    }
    // Only the outermost call decides: byte_size(crypto:hash(sha256, Data)) is a size, not a digest.
    AstNode callNode = operand.is(ErlangGrammarImpl.callExpression)
      ? operand : operand.getFirstDescendant(ErlangGrammarImpl.callExpression);
    if (callNode == null || callNode.getTokens().size() != tokens.size()) {
      return false;
    }
    ErlangCall call = ErlangCall.fromCall(callNode);
    return call != null && isCryptoDigest(call);
  }

  static boolean isSecretName(String name) {
    if (!ErlangAst.isVariable(name)) {
      return false;
    }
    // _Hash splits into "" and "Hash": drop the empty words before counting them
    List<String> words = new ArrayList<>();
    for (String word : WORD_BOUNDARY.split(name)) {
      if (!word.isEmpty()) {
        words.add(word);
      }
    }
    // A lone Hash is usually the hash algorithm (sha256), as in ssl and public_key.
    if (words.size() == 1 && "hash".equalsIgnoreCase(words.get(0))) {
      return false;
    }
    boolean secret = false;
    for (String word : words) {
      String lower = word.toLowerCase(Locale.ROOT);
      if (METADATA_WORDS.contains(lower)) {
        // MACSize, SigAlg, HashMethod describe the value, they are not the value.
        return false;
      }
      secret |= SECRET_WORDS.contains(lower);
    }
    return secret;
  }

  private static boolean isCryptoDigest(ErlangCall call) {
    if (!call.isModule("crypto")) {
      return false;
    }
    for (String[] function : CRYPTO_FUNCTIONS) {
      for (int i = 1; i < function.length; i++) {
        if (call.is("crypto", function[0], Integer.parseInt(function[i]))) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * The other side must be computed or received: comparisons with undefined, &lt;&lt;&gt;&gt; or a constant
   * do not leak a secret.
   */
  private static boolean isComputed(AstNode operand) {
    return ErlangAst.containsVariable(operand) || !operand.getDescendants(ErlangGrammarImpl.callExpression).isEmpty()
      || operand.is(ErlangGrammarImpl.callExpression);
  }

}
