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
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A synchronous call with an infinite timeout blocks the caller forever when the callee is stuck,
 * which can deadlock a supervision tree. In the default profile, even though the call is often intentional.
 */
@Rule(key = "InfiniteTimeoutCall", priority = Priority.MINOR, tags = "pitfall")
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MINOR)
@SqaleConstantRemediation("10min")
public class InfiniteTimeoutCallCheck extends AbstractCallCheck {

  private static final String INFINITY = "infinity";
  private static final Set<String> TIMEOUT_TAGS = new HashSet<>(Arrays.asList("dirty_timeout", "clean_timeout"));

  @Override
  protected void visitCall(ErlangCall call) {
    boolean synchronousCall = call.is("gen_server", "call", 3) || call.is("gen_statem", "call", 3)
      || call.is("gen_event", "call", 4) || call.is("gen", "call", 4);
    if (synchronousCall && isInfinite(call)) {
      report(call.node(), "Make sure an infinite timeout is intended here; a stuck callee blocks this"
        + " process forever.");
    }
  }

  /**
   * infinity, or for gen_statem:call/3 also {dirty_timeout, infinity} and {clean_timeout, infinity}.
   */
  private static boolean isInfinite(ErlangCall call) {
    AstNode timeout = call.lastArgument();
    if (INFINITY.equals(ErlangAst.atomValue(timeout))) {
      return true;
    }
    if (!call.isModule("gen_statem")) {
      return false;
    }
    List<AstNode> elements = ErlangAst.tupleElements(timeout);
    return elements.size() == 2 && TIMEOUT_TAGS.contains(ErlangAst.atomValue(elements.get(0)))
      && INFINITY.equals(ErlangAst.atomValue(elements.get(1)));
  }

}