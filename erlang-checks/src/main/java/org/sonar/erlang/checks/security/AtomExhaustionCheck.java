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

/**
 * Atoms are never garbage collected and the atom table is limited (1,048,576 by default):
 * creating atoms from external data can crash the whole node.
 */
@Rule(key = "AtomExhaustion", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("10min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {400, 770})
public class AtomExhaustionCheck extends AbstractCallCheck {

  @Override
  protected void visitCall(ErlangCall call) {
    String safe;
    if (call.isBif("list_to_atom", 1)) {
      safe = "list_to_existing_atom/1";
    } else if (call.isBif("binary_to_atom", 1, 2)) {
      safe = "binary_to_existing_atom/1,2";
    } else {
      return;
    }
    if (ErlangAst.isConstantString(call.argument(0))) {
      return;
    }
    report(call.node(), "Make sure the converted data cannot come from outside: atoms are never garbage collected."
      + " Prefer " + safe + " or keep the value as a binary.");
  }

}