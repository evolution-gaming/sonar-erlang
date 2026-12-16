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
import org.sonar.erlang.parser.ErlangGrammarImpl;
import org.sonar.squidbridge.annotations.SqaleConstantRemediation;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A file path assembled from data ("../../etc/passwd") can leave the intended directory. The check reports
 * file operations whose path is built in place from a variable, unless the same function clause checks a
 * part with filelib:safe_relative_path/2.
 */
@Rule(key = "PathTraversal", priority = Priority.MAJOR)
@BelongsToProfile(title = CheckList.REPOSITORY_NAME, priority = Priority.MAJOR)
@SqaleConstantRemediation("15min")
@RuleMetadata(type = "SECURITY_HOTSPOT", cwe = {22}, owaspTop10 = {"A1"})
public class PathTraversalCheck extends AbstractCallCheck {

  private static final String MESSAGE = "Make sure this path cannot be controlled by a user; check the user part"
    + " with filelib:safe_relative_path/2.";

  /** file functions whose first argument is a path. */
  private static final Set<String> PATH_FUNCTIONS = new HashSet<>(Arrays.asList(
    "read_file", "write_file", "open", "delete", "consult", "eval", "script", "list_dir", "make_dir", "del_dir",
    "del_dir_r", "read_file_info", "read_link", "rename", "copy"));

  /** file functions whose second argument is a path too. */
  private static final Set<String> TWO_PATH_FUNCTIONS = new HashSet<>(Arrays.asList("rename", "copy"));

  @Override
  protected void visitCall(ErlangCall call) {
    if (!call.isModule("file") || call.isReference() || !PATH_FUNCTIONS.contains(call.function())
      || TestFiles.isTestFile(getContext().getFile())) {
      return;
    }
    int paths = TWO_PATH_FUNCTIONS.contains(call.function()) ? 2 : 1;
    for (int i = 0; i < paths; i++) {
      if (isBuiltFromData(call.argument(i)) && !checksRelativePath(call.node())) {
        report(call.node(), MESSAGE);
        return;
      }
    }
  }

  /**
   * filename:join(Dir, Name), filename:join([Dir, Name]), Dir ++ "/" ++ Name, &lt;&lt;Dir/binary, Name/binary&gt;&gt;:
   * a part after the first one uses a variable. The first part is usually the trusted base directory, so
   * filename:join(Dir, "ui.html") is not reported. A lone variable or a call such as cache_file(Name) is not
   * reported either, its origin is not known here.
   */
  static boolean isBuiltFromData(AstNode path) {
    AstNode node = ErlangAst.unwrap(path);
    if (node == null) {
      return false;
    }
    if (node.is(ErlangGrammarImpl.callExpression)) {
      ErlangCall call = ErlangCall.fromCall(node);
      if (call == null || !call.isModule("filename") || !"join".equals(call.function())) {
        return false;
      }
      if (call.arity() == 2) {
        return ErlangAst.containsVariable(call.argument(1));
      }
      return call.arity() == 1 && anyAfterFirst(ErlangAst.listElements(call.argument(0)));
    }
    if (node.is(ErlangGrammarImpl.listOperationExpression)) {
      List<AstNode> operands = new ArrayList<>();
      for (AstNode child : node.getChildren()) {
        if (!child.is(ErlangGrammarImpl.plusplus, ErlangGrammarImpl.minusminus)) {
          operands.add(child);
        }
      }
      return anyAfterFirst(operands);
    }
    if (node.is(ErlangGrammarImpl.binaryLiteral)) {
      return anyAfterFirst(node.getChildren(ErlangGrammarImpl.binaryElement));
    }
    return false;
  }

  private static boolean anyAfterFirst(List<AstNode> parts) {
    for (int i = 1; i < parts.size(); i++) {
      if (ErlangAst.containsVariable(parts.get(i))) {
        return true;
      }
    }
    return false;
  }

  private static boolean checksRelativePath(AstNode node) {
    AstNode clause = node.getFirstAncestor(ErlangGrammarImpl.functionClause);
    if (clause == null) {
      return false;
    }
    for (AstNode callNode : clause.getDescendants(ErlangGrammarImpl.callExpression)) {
      ErlangCall call = ErlangCall.fromCall(callNode);
      if (call != null && (call.is("filelib", "safe_relative_path") || call.is("filename", "safe_relative_path"))) {
        return true;
      }
    }
    return false;
  }

}