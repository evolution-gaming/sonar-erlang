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

import java.io.File;

/**
 * Recognises test modules. Common Test suites (*_SUITE.erl), EUnit modules (*_tests.erl) and every module under a
 * test/ directory (rebar3 layout: *_testlib.erl, *_test_helpers.erl) carry dummy credentials and shortcuts on
 * purpose, so the security checks skip them.
 */
public final class TestFiles {

  private TestFiles() {
  }

  /**
   * True for a test module: by its name or by a nearby test/ directory.
   */
  public static boolean isTestFile(File file) {
    return file != null && (isTestFileName(file.getName()) || isInTestDirectory(file.getPath()));
  }

  static boolean isTestFileName(String name) {
    return name.endsWith("_SUITE.erl") || name.endsWith("_tests.erl");
  }

  /**
   * Only the two directories nearest to the file count (test/foo_testlib.erl, test/props/prop_foo.erl), so a
   * checkout under some ancestor directory named "test" does not exempt the whole project. A file directly
   * under src/test/ or src/test/resources/ holds test code or fixtures and counts as a test file; one deeper
   * down, such as src/test/resources/checks/security/x.erl, does not.
   */
  static boolean isInTestDirectory(String path) {
    String[] parts = path.replace('\\', '/').split("/");
    int fileIndex = parts.length - 1;
    for (int i = Math.max(0, fileIndex - 2); i < fileIndex; i++) {
      if ("test".equals(parts[i])) {
        return true;
      }
    }
    return false;
  }

}