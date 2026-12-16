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

import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.regex.Pattern;

/**
 * DES, 3DES, RC2, RC4 and Blowfish are broken or deprecated, and ECB mode leaks patterns of the plaintext.
 */
@Rule(key = "WeakCipherAlgorithm", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "VULNERABILITY", cwe = {327}, owaspTop10 = {"A2"})
public class WeakCipherAlgorithmCheck extends AbstractCallCheck {

  private static final Pattern WEAK = Pattern.compile("(?:des|blowfish|bf_|rc2|rc4).*+|.*_ecb");

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.isModule("crypto")) {
      return;
    }
    String name = call.function();
    boolean cipherCall = "crypto_one_time".equals(name) || "crypto_init".equals(name)
      || "crypto_one_time_aead".equals(name) || "crypto_one_time_aead_init".equals(name)
      || "crypto_dyn_iv_init".equals(name) || "block_encrypt".equals(name) || "block_decrypt".equals(name)
      || "stream_init".equals(name);
    if (!cipherCall) {
      return;
    }
    String cipher = ErlangAst.atomValue(call.argument(0));
    if (cipher != null && WEAK.matcher(cipher).matches()) {
      report(call.node(), "Use a strong cipher such as aes_256_gcm or chacha20_poly1305 instead of " + cipher + ".");
    }
  }

}