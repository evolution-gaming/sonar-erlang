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
 * Before OTP 27 xmerl_scan expands the entities a document declares unless told otherwise, which allows XML
 * external entity (XXE) attacks and entity expansion (billion laughs) on untrusted documents.
 * {fetch_external_DTD, true} makes it fetch external DTDs on every release.
 */
@Rule(key = "XmerlXxe", priority = Priority.CRITICAL)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.CRITICAL)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {611, 776}, owaspTop10 = {"A5"})
public class XmerlXxeCheck extends AbstractCallCheck {

  private static final String MESSAGE = "Make sure this XML parser rejects entity declarations: pass"
    + " {allow_entities, false} and do not fetch external DTDs.";

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.is("xmerl_scan", "string") && !call.is("xmerl_scan", "file")) {
      return;
    }
    // without options the defaults apply, and they expand entities before OTP 27; with options, only a
    // literal list is judged
    if (call.arity() == 1 || (call.arity() == 2 && isUnsafe(call.argument(1)))) {
      report(call.node(), MESSAGE);
    }
  }

  /**
   * True for a literal option list whose last allow_entities is not false, or whose last fetch_external_DTD is
   * true: as in xmerl_scan, the last value of an option wins. A fetch_fun does not stop entity expansion, so
   * it does not make the list safe. A list with an element that is not a tuple with an atom key (a variable,
   * a macro, a call, the tail after |), or with an allow_entities value that is not an atom, is not known and
   * is not reported, nor are options in a variable. A last fetch_external_DTD that is not an atom is not known
   * either and only counts as not fetching.
   */
  private static boolean isUnsafe(AstNode options) {
    if (options == null || !ErlangAst.isListLiteral(options)) {
      return false;
    }
    String allowEntities = null;
    String fetchExternalDtd = "false";
    for (AstNode option : ErlangAst.listElements(options)) {
      List<AstNode> tuple = ErlangAst.tupleElements(option);
      String key = optionKey(tuple);
      if (key == null) {
        return false;
      }
      String value = optionValue(tuple);
      if ("allow_entities".equals(key)) {
        if (value == null) {
          return false;
        }
        allowEntities = value;
      } else if ("fetch_external_DTD".equals(key)) {
        fetchExternalDtd = value;
      }
    }
    // a fetch_external_DTD value that is not an atom is not known, so only a literal true counts
    return !"false".equals(allowEntities) || "true".equals(fetchExternalDtd);
  }

  /** The atom key of an option tuple, or null when the option is not a tuple with an atom first element. */
  private static String optionKey(List<AstNode> tuple) {
    return tuple.isEmpty() ? null : ErlangAst.atomValue(tuple.get(0));
  }

  /** The atom value of a 2-tuple option, or null when the option has another size or a non-atom value. */
  private static String optionValue(List<AstNode> tuple) {
    return tuple.size() == 2 ? ErlangAst.atomValue(tuple.get(1)) : null;
  }

}