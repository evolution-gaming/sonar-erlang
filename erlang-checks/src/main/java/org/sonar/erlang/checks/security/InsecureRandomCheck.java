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
 * The rand and random modules are not cryptographically secure. In the default profile as a security hotspot:
 * rand is mostly used for jitter and sampling, where it is fine, so the hotspot only asks for a review.
 */
@Rule(key = "InsecureRandom", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("10min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {330, 338}, owaspTop10 = {"A2"})
public class InsecureRandomCheck extends AbstractCallCheck {

  /**
   * Only the variants that use the implicit process-dictionary state. The *_s variants take an
   * explicit state, which may come from crypto:rand_seed_s/0 and is then cryptographically strong.
   * rand:seed/1,2 is not listed: it returns no random value, and the calls that consume the seeded
   * state are reported themselves.
   */
  private static final Set<String> RAND = new HashSet<>(Arrays.asList(
    "uniform", "uniform_real", "bytes", "normal"));

  /**
   * Every random function except seed/0,1,3 and seed0/0, which return no random value (same reasoning as rand:seed).
   */
  private static boolean isRandomValue(String function) {
    return function != null && !function.startsWith("seed");
  }

  @Override
  protected void visitCall(ErlangCall call) {
    boolean weak = (call.isModule("random") && isRandomValue(call.function()))
      || (call.isModule("rand") && RAND.contains(call.function()));
    if (weak) {
      report(call.node(), "Make sure that using this pseudorandom number generator is safe here;"
        + " use crypto:strong_rand_bytes/1 for tokens, keys and nonces.");
    }
  }

}