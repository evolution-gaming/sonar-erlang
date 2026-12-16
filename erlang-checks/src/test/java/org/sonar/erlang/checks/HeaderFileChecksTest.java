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

import org.junit.Test;
import org.sonar.erlang.ErlangAstScanner;
import org.sonar.squidbridge.AstScanner;
import org.sonar.squidbridge.SquidAstVisitor;
import org.sonar.squidbridge.api.CheckMessage;
import org.sonar.squidbridge.api.SourceCode;
import org.sonar.squidbridge.api.SourceFile;
import org.sonar.squidbridge.checks.CheckMessagesVerifier;
import org.sonar.squidbridge.indexer.QueryByType;
import org.sonar.sslr.parser.LexerlessGrammar;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertFalse;

/**
 * Header files (.hrl) have no -module attribute and can start with a function,
 * which used to crash several checks and metrics with NullPointerExceptions.
 */
public class HeaderFileChecksTest {

  private static final File HEADER = new File("src/test/resources/checks/header_no_module.hrl");

  @Test
  public void all_checks_run_on_header_without_module() throws Exception {
    List<SquidAstVisitor<LexerlessGrammar>> checks = new ArrayList<>();
    for (Class<?> clazz : CheckList.getChecks()) {
      checks.add((SquidAstVisitor<LexerlessGrammar>) clazz.getDeclaredConstructor().newInstance());
    }
    @SuppressWarnings("unchecked")
    SquidAstVisitor<LexerlessGrammar>[] visitors = checks.toArray(new SquidAstVisitor[0]);
    AstScanner<LexerlessGrammar> scanner = ErlangAstScanner.create(StandardCharsets.UTF_8, visitors);
    scanner.scanFiles(Collections.singletonList(HEADER));

    for (SourceCode source : scanner.getIndex().search(new QueryByType(SourceFile.class))) {
      for (CheckMessage message : source.getCheckMessages()) {
        assertFalse("Unexpected parsing error: " + message.getDefaultMessage(),
          message.getCheck() instanceof ParsingErrorCheck);
      }
    }
  }

  @Test
  public void tail_recursion_in_header() {
    SourceFile file = TestHelper.scanSingleFile(HEADER, new IsTailRecursiveCheck());
    CheckMessagesVerifier.verify(file.getCheckMessages()).next().atLine(3).noMore();
  }

  @Test
  public void specs_for_first_form_in_header_and_ifdef() {
    MethodMustHaveSpecs check = new MethodMustHaveSpecs();
    check.setDefaultSpecsType("attribute");
    SourceFile file = TestHelper.scanSingleFile(HEADER, check);
    CheckMessagesVerifier.verify(file.getCheckMessages())
      .next().atLine(2)
      .next().atLine(6)
      .noMore();
  }

}