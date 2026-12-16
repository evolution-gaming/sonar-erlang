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

import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * MD4, MD5 and SHA-1 are not collision resistant and must not be used for security purposes.
 */
@Rule(key = "WeakHashAlgorithm", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {327, 328}, owaspTop10 = {"A2"})
public class WeakHashAlgorithmCheck extends AbstractCallCheck {

  /** RIPEMD-160 is not listed: no practical collision is known, and it is still required by Bitcoin-style formats. */
  private static final Set<String> WEAK = new HashSet<>(Arrays.asList("md4", "md5", "sha"));

  @Override
  protected void visitCall(ErlangCall call) {
    if (call.is("erlang", "md5", 1) || call.is("erlang", "md5_init", 0)) {
      report(call.node(), message("md5"));
    } else if (call.is("crypto", "hash", 2) || call.is("crypto", "hash_init", 1)) {
      String algorithm = ErlangAst.atomValue(call.argument(0));
      if (algorithm != null && WEAK.contains(algorithm)) {
        report(call.node(), message(algorithm));
      }
    }
  }

  private static String message(String algorithm) {
    return "Make sure that hashing with " + algorithm + " is safe here; use sha256 or stronger"
      + " for security purposes.";
  }

}