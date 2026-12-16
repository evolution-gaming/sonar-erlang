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
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0 are deprecated (RFC 8996).
 */
@Rule(key = "WeakTlsVersion", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "VULNERABILITY", cwe = {326, 327}, owaspTop10 = {"A2"})
public class WeakTlsVersionCheck extends AbstractKeyValueCheck {

  private static final Set<String> WEAK = new HashSet<>(Arrays.asList("sslv3", "tlsv1", "tlsv1.1", "dtlsv1"));

  /**
   * Only atoms written as elements of the list literal count: Supported -- [tlsv1] or
   * [V || V &lt;- Supported, V =/= tlsv1] remove weak versions instead of enabling them.
   */
  @Override
  protected void visitPair(AstNode pair, String key, AstNode value) {
    if (!"versions".equals(key)) {
      return;
    }
    for (AstNode element : ErlangAst.listElements(value)) {
      String version = ErlangAst.atomValue(element);
      if (version != null && WEAK.contains(version)) {
        report(pair, "Only allow 'tlsv1.2' and 'tlsv1.3' (and 'dtlsv1.2'): older protocol versions are deprecated.");
        return;
      }
    }
  }

}