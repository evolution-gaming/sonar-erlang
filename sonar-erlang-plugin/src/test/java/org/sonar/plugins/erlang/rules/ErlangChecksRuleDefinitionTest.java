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
package org.sonar.plugins.erlang.rules;

import java.util.List;

import org.junit.Test;
import org.sonar.api.rules.RuleType;
import org.sonar.api.server.rule.RulesDefinition;
import org.sonar.erlang.checks.CheckList;

import static org.fest.assertions.Assertions.assertThat;

public class ErlangChecksRuleDefinitionTest {

  @Test
  public void test() {
    RulesDefinition.Context context = new RulesDefinition.Context();
    ErlangChecksRuleDefinition ruleDefinition = new ErlangChecksRuleDefinition();

    ruleDefinition.define(context);

    RulesDefinition.Repository repository = context.repository(CheckList.REPOSITORY_KEY);

    assertThat(repository.name()).isEqualTo(CheckList.REPOSITORY_NAME);

    List<RulesDefinition.Rule> rules = repository.rules();

    assertThat(rules.size()).isEqualTo(CheckList.getChecks().size());
  }

  @Test
  public void security_rules_have_type_and_standards() {
    RulesDefinition.Context context = new RulesDefinition.Context();
    new ErlangChecksRuleDefinition().define(context);
    RulesDefinition.Repository repository = context.repository(CheckList.REPOSITORY_KEY);

    RulesDefinition.Rule verifyNone = repository.rule("TlsVerifyNone");
    assertThat(verifyNone.type()).isEqualTo(RuleType.VULNERABILITY);
    assertThat(verifyNone.securityStandards()).contains("cwe:295", "owaspTop10-2021:a2", "owaspTop10-2021:a7");
    assertThat(verifyNone.tags()).contains("cwe", "owasp-a2");

    RulesDefinition.Rule binaryToTerm = repository.rule("UnsafeBinaryToTerm");
    assertThat(binaryToTerm.type()).isEqualTo(RuleType.SECURITY_HOTSPOT);
    assertThat(binaryToTerm.securityStandards()).contains("cwe:502", "owaspTop10-2021:a8");

    assertThat(repository.rule("LineLength").type()).isEqualTo(RuleType.CODE_SMELL);
    for (RulesDefinition.Rule rule : rules(repository)) {
      assertThat(rule.name()).as(rule.key()).isNotEmpty();
      assertThat(rule.htmlDescription()).as(rule.key()).isNotEmpty();
    }
  }

  private static List<RulesDefinition.Rule> rules(RulesDefinition.Repository repository) {
    return repository.rules();
  }

}
