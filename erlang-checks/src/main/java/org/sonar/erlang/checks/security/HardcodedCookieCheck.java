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

import com.sonar.sslr.api.AstNode;
import org.sonar.check.BelongsToProfile;
import org.sonar.check.Priority;
import org.sonar.check.Rule;
import org.sonar.erlang.checks.CheckList;
import org.sonar.erlang.checks.RuleMetadata;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

/**
 * The distribution cookie is the only secret that protects a node: whoever knows it can run any code on it.
 */
@Rule(key = "HardcodedCookie", priority = Priority.BLOCKER)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.BLOCKER)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "VULNERABILITY", cwe = {798, 321}, owaspTop10 = {"A7"})
public class HardcodedCookieCheck extends AbstractCallCheck {

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.isBif("set_cookie", 1, 2) && !call.is("auth", "set_cookie", 1, 2)) {
      return;
    }
    AstNode cookie = call.lastArgument();
    if (cookie != null && (ErlangAst.atomValue(cookie) != null || ErlangAst.isConstantString(cookie))) {
      report(call.node(), "Do not hard-code the distribution cookie; read it from a protected file"
        + " or the environment.");
    }
  }

}