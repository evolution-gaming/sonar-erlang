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

import com.sonar.sslr.api.Token;

/**
 * SSLR tokens only expose their start line. Literals such as OTP 27 triple-quoted strings can span several
 * lines, so line-based checks need to account for the lines occupied by the token itself.
 */
final class TokenLines {

  private TokenLines() {
  }

  static int endLine(Token token) {
    String value = token.getOriginalValue();
    if (value == null) {
      value = token.getValue();
    }
    int line = token.getLine();
    if (value == null) {
      return line;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      // "\r\n" counts once: its '\n' is counted, so a '\r' only counts when no '\n' follows.
      boolean crlf = c == '\r' && i + 1 < value.length() && value.charAt(i + 1) == '\n';
      if (c == '\n' || (c == '\r' && !crlf)) {
        line++;
      }
    }
    return line;
  }
}
