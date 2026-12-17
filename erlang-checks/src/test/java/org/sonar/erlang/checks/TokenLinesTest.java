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

import com.sonar.sslr.api.GenericTokenType;
import com.sonar.sslr.api.Token;
import org.junit.Test;

import java.net.URI;

import static org.fest.assertions.Assertions.assertThat;

public class TokenLinesTest {

  @Test
  public void singleLineTokenEndsOnItsStartLine() {
    assertThat(TokenLines.endLine(token("abc"))).isEqualTo(3);
  }

  @Test
  public void countsLineFeeds() {
    assertThat(TokenLines.endLine(token("a\nb\nc"))).isEqualTo(5);
  }

  @Test
  public void countsCrLfOnce() {
    assertThat(TokenLines.endLine(token("a\r\nb\r\nc"))).isEqualTo(5);
  }

  @Test
  public void countsLoneCarriageReturns() {
    assertThat(TokenLines.endLine(token("a\rb\r"))).isEqualTo(5);
  }

  @Test
  public void countsMixedLineEndings() {
    assertThat(TokenLines.endLine(token("a\r\nb\rc\nd"))).isEqualTo(6);
  }

  private static Token token(String value) {
    return Token.builder()
      .setType(GenericTokenType.LITERAL)
      .setValueAndOriginalValue(value)
      .setURI(URI.create("tests://unittest"))
      .setLine(3)
      .setColumn(0)
      .build();
  }
}
