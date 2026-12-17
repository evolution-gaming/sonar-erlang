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
package org.sonar.plugins.erlang.xref;

import org.junit.Before;
import org.junit.Test;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.fs.TextRange;
import org.sonar.api.batch.fs.internal.DefaultInputFile;
import org.sonar.api.batch.fs.internal.TestInputFileBuilder;
import org.sonar.api.batch.rule.internal.ActiveRulesBuilder;
import org.sonar.api.batch.rule.internal.NewActiveRule;
import org.sonar.api.batch.sensor.internal.SensorContextTester;
import org.sonar.api.batch.sensor.issue.Issue;
import org.sonar.api.batch.sensor.issue.IssueLocation;
import org.sonar.api.config.internal.MapSettings;
import org.sonar.api.rule.RuleKey;
import org.sonar.plugins.erlang.ErlangPlugin;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

public class XrefSensorTest {

  private static final String[] XREF_RULES = {"X001", "X002", "X003", "X004", "X005", "X006", "X007"};

  private final File basedir = new File("src/test/resources/org/sonar/plugins/erlang/xref_project/");
  private SensorContextTester context;

  @Before
  public void setUp() throws Exception {
    context = SensorContextTester.create(basedir);
    activate(XREF_RULES);
    addFile("src/r3.erl");
    addFile("src/r3b.erl");
  }

  /**
   * Real rebar3 3.26 / OTP 26 output: "path:line: Warning: ..." rows, a leading "===> " on the
   * first row, a "path: " prefix without a line, and unprefixed "is undefined function" rows.
   */
  @Test
  public void importsRebar3ReportWithPathAndLine() throws Exception {
    List<String> issues = run("xref.log");

    assertThat(issues).containsExactlyInAnyOrder(
        "X003 r3.erl:14",
        "X004 r3.erl:6", "X004 r3.erl:8", "X004 r3.erl:10", "X004 r3.erl:12", "X004 r3.erl:16",
        // h/1 and h2/1 are defined in r3.hrl (lines 6 and 8); rebar3 reports them with the
        // r3.erl path, so they land on those lines of r3.erl (known limitation).
        "X004 r3.erl:6", "X004 r3.erl:8",
        "X001 r3.erl:10", "X001 r3.erl:12", "X001 r3.erl:8",
        // "lists.erl:" and the unprefixed X002 rows name a callee module that is not in the
        // project, so they produce no issue.
        "X005 r3b.erl:4",
        "X006 r3.erl:12");
  }

  /**
   * Old-style rows without a prefix keep the old behaviour (file found by module, no line); a line
   * beyond the file and a path that is not in the project fall back to the same.
   */
  @Test
  public void importsLegacyReportWithoutLines() throws Exception {
    List<String> issues = run("xref-legacy.log");

    assertThat(issues).containsExactlyInAnyOrder(
        "X003 r3.erl",
        "X004 r3.erl",
        "X005 r3b.erl",
        "X006 r3.erl",
        // src/r3.erl:40 is beyond the end of r3.erl
        "X004 r3.erl",
        // other/src/r3.erl is not a project file, so the module is used and its line is dropped
        "X004 r3.erl");
  }

  @Test
  public void issueMessageHasNoPathPrefix() throws Exception {
    run("xref.log");

    assertThat(context.allIssues()).isNotEmpty();
    for (Issue issue : context.allIssues()) {
      assertThat(issue.primaryLocation().message()).startsWith("Warning: ");
    }
  }

  @Test
  public void skipsInactiveRules() throws Exception {
    activate("X004");

    List<String> issues = run("xref.log");

    assertThat(issues).hasSize(7).allMatch(issue -> issue.startsWith("X004 "));
  }

  @Test
  public void missingReportCreatesNoIssues() throws Exception {
    assertThat(run("does-not-exist.log")).isEmpty();
  }

  private List<String> run(String reportFile) {
    MapSettings settings = new MapSettings();
    settings.setProperty(ErlangPlugin.XREF_FILENAME_KEY, reportFile);
    context.setSettings(settings);

    new XrefSensor().execute(context);

    List<String> found = new ArrayList<>();
    for (Issue issue : context.allIssues()) {
      IssueLocation location = issue.primaryLocation();
      InputFile file = (InputFile) location.inputComponent();
      TextRange range = location.textRange();
      found.add(issue.ruleKey().rule() + " " + file.filename()
          + (range == null ? "" : ":" + range.start().line()));
    }
    return found;
  }

  private void activate(String... keys) {
    ActiveRulesBuilder rules = new ActiveRulesBuilder();
    for (String key : keys) {
      rules.addRule(new NewActiveRule.Builder()
          .setRuleKey(RuleKey.of(XrefRuleDefinition.REPOSITORY_KEY, key))
          .build());
    }
    context.setActiveRules(rules.build());
  }

  private void addFile(String path) throws Exception {
    DefaultInputFile file = new TestInputFileBuilder("test", path)
        .setLanguage("erlang")
        .setType(InputFile.Type.MAIN)
        .setModuleBaseDir(basedir.toPath())
        .setCharset(StandardCharsets.UTF_8)
        .initMetadata(new String(Files.readAllBytes(basedir.toPath().resolve(path)), StandardCharsets.UTF_8))
        .build();
    context.fileSystem().add(file);
  }
}
