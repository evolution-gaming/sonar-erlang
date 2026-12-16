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

import java.util.List;

/**
 * os:cmd/1,2 and open_port({spawn, Command}, ...) run the command through a shell.
 * Commands built from variables may allow command injection. Constant commands are not reported.
 */
@Rule(key = "OsCommandExecution", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {78, 88}, owaspTop10 = {"A3"})
public class OsCommandExecutionCheck extends AbstractCallCheck {

  @Override
  protected void visitCall(ErlangCall call) {
    if (call.is("os", "cmd", 1, 2)) {
      if (!ErlangAst.isConstantString(call.argument(0))) {
        report(call.node(), "Make sure this shell command cannot be controlled from outside; prefer"
          + " open_port({spawn_executable, Path}, [{args, Args}]) which does not use a shell.");
      }
    } else if (call.isBif("open_port", 2) && !call.isReference()) {
      List<AstNode> portName = ErlangAst.tupleElements(call.argument(0));
      if (portName.size() == 2 && "spawn".equals(ErlangAst.atomValue(portName.get(0)))
        && !ErlangAst.isConstantString(portName.get(1))) {
        report(call.node(), "Make sure this shell command cannot be controlled from outside; prefer"
          + " {spawn_executable, Path} with {args, Args}, which does not use a shell.");
      }
    }
  }

}