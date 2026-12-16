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

import java.util.Collections;

/**
 * binary_to_term/1 on untrusted data can create atoms (atom exhaustion) and external funs.
 */
@Rule(key = "UnsafeBinaryToTerm", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("10min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {502, 400}, owaspTop10 = {"A8"})
public class UnsafeBinaryToTermCheck extends AbstractCallCheck {

  private static final String MESSAGE = "Make sure this binary cannot come from an untrusted source,"
    + " or decode it with binary_to_term(Bin, [safe]).";

  @Override
  protected void visitCall(ErlangCall call) {
    if (call.isBif("binary_to_term", 1)) {
      report(call.node(), MESSAGE);
    } else if (call.isBif("binary_to_term", 2)) {
      AstNode options = call.argument(1);
      // a variable may hold [safe]: only literal option lists are checked
      if (options != null && ErlangAst.isListLiteral(options)
        && !ErlangAst.containsAtom(options, Collections.singleton("safe"))) {
        report(call.node(), MESSAGE);
      }
    }
  }

}