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
import org.sonar.squidbridge.api.SourceFile;
import org.sonar.squidbridge.checks.CheckMessagesVerifier;

import java.io.File;

public class ObsoleteMaybeFeatureCheckTest {

  private static final String MESSAGE = "Remove this attribute if the code only targets OTP 27 or later, where the"
    + " maybe expression is enabled by default.";

  @Test
  public void test() {
    SourceFile file = TestHelper.scanSingleFile(new File("src/test/resources/checks/obsolete_maybe_feature.erl"),
      new ObsoleteMaybeFeatureCheck());
    // 2 plain, 8 quoted atom, 10 under -ifdef(LEGACY), 21 under a macro that only contains the name, 31 with a
    // comment inside; 5, 16 (nested), 25 (-elif) and 29 (-else of an OTP_RELEASE -if) are guarded by OTP_RELEASE
    CheckMessagesVerifier.verify(file.getCheckMessages())
      .next().atLine(2).withMessage(MESSAGE)
      .next().atLine(8).withMessage(MESSAGE)
      .next().atLine(10).withMessage(MESSAGE)
      .next().atLine(21).withMessage(MESSAGE)
      .next().atLine(31).withMessage(MESSAGE)
      .noMore();
  }

  @Test
  public void otp_release_name() {
    org.junit.Assert.assertTrue(ObsoleteMaybeFeatureCheck.isOtpReleaseName("OTP_RELEASE"));
    org.junit.Assert.assertTrue(ObsoleteMaybeFeatureCheck.isOtpReleaseName("?OTP_RELEASE"));
    org.junit.Assert.assertFalse(ObsoleteMaybeFeatureCheck.isOtpReleaseName("MY_OTP_RELEASE"));
    org.junit.Assert.assertFalse(ObsoleteMaybeFeatureCheck.isOtpReleaseName("?OTP_RELEASE_X"));
  }

}