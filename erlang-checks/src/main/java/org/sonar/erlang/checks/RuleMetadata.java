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
package org.sonar.erlang.checks;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Extra rule metadata that the squid-bridge annotations cannot express: the rule type
 * and the security standards. The plugin reads it when it defines the rule repository.
 * Strings are used so that this module does not need the SonarQube API at compile time.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
public @interface RuleMetadata {

  /**
   * Name of a {@code org.sonar.api.rules.RuleType}: CODE_SMELL, BUG, VULNERABILITY or SECURITY_HOTSPOT.
   */
  String type() default "";

  /**
   * CWE identifiers, e.g. {@code 502} for CWE-502.
   */
  int[] cwe() default {};

  /**
   * OWASP Top 10 2021 categories, e.g. {@code "A3"} for A03:2021 Injection.
   */
  String[] owaspTop10() default {};

}