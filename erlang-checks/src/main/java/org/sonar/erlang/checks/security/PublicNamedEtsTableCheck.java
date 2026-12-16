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
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

/**
 * A public named ETS table can be read and written by every process of the node under a well-known name, so
 * any code can corrupt or read the state behind it. In the default profile as a security hotspot: shared
 * caches are often public on purpose, so the hotspot only asks for a review.
 */
@Rule(key = "PublicNamedEtsTable", priority = Priority.MINOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MINOR)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {284, 362}, owaspTop10 = {"A1"})
public class PublicNamedEtsTableCheck extends AbstractCallCheck {

  private static final Set<String> ACCESS_OPTIONS = new HashSet<>(Arrays.asList("public", "protected", "private"));

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.is("ets", "new", 2) || call.isReference()) {
      return;
    }
    boolean isPublic = false;
    boolean isNamed = false;
    boolean overridable = false;
    // only a literal option list is checked: a variable may hold anything. ets:new/2 applies the last access
    // option, so a later protected or private overrides an earlier public, and so may an element that is not
    // known (a variable, a macro, the tail after |) when it comes after the access option.
    for (AstNode option : ErlangAst.listElements(call.argument(1))) {
      String atom = ErlangAst.atomValue(option);
      if (ACCESS_OPTIONS.contains(atom)) {
        isPublic = "public".equals(atom);
        overridable = false;
      } else if (atom == null && ErlangAst.tupleElements(option).isEmpty()) {
        overridable = true;
      }
      isNamed |= "named_table".equals(atom);
    }
    if (isPublic && isNamed && !overridable) {
      report(call.node(), "Make sure every process of the node may write to this table; use protected and"
        + " write through the owner process otherwise.");
    }
  }

}