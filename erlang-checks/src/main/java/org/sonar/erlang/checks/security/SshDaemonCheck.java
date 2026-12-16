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
 * An SSH daemon gives a remote shell (by default an Erlang shell with full access to the node).
 * CVE-2025-32433 showed how critical this exposed surface is.
 */
@Rule(key = "SshDaemon", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("30min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {284, 306}, owaspTop10 = {"A5", "A7"})
public class SshDaemonCheck extends AbstractCallCheck {

  @Override
  protected void visitCall(ErlangCall call) {
    if (call.is("ssh", "daemon", 1, 2, 3)) {
      report(call.node(), "Make sure this SSH daemon is hardened: bind it to a trusted interface, restrict"
        + " auth_methods and users, replace or disable the Erlang shell, and keep OTP patched.");
    }
  }

}