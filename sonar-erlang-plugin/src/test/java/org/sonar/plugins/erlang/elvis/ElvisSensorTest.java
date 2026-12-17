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
package org.sonar.plugins.erlang.elvis;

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

public class ElvisSensorTest {

  private final File basedir = new File("src/test/resources/org/sonar/plugins/erlang/elvis_project/");
  private SensorContextTester context;

  @Before
  public void setUp() throws Exception {
    context = SensorContextTester.create(basedir);
    activateAll();
    addFile("src/el.erl");
  }

  /**
   * Real rebar3_lint 6.0.1 output in the parsable format, with the current elvis_core rule names.
   */
  @Test
  public void importsParsableReportWithCurrentRuleNames() throws Exception {
    assertThat(run("elvis.log")).containsExactlyInAnyOrder(
        "E002 src/el.erl:6",
        "E001 src/el.erl:4",
        "E008 src/el.erl:6",
        "E025 src/el.erl:4");
  }

  @Test
  public void issueMessageIsElvisMessage() throws Exception {
    run("elvis.log");

    List<String> messages = new ArrayList<>();
    for (Issue issue : context.allIssues()) {
      messages.add(issue.primaryLocation().message());
    }
    assertThat(messages).contains("At line 6, column 7, an unexpected tab character was found; prefer spaces.");
  }

  /**
   * Old and new names map to the same rule. Lines of -1 and 0 (file-level findings) and lines
   * beyond the file give a file-level issue; unknown rules, bad lines and unknown files are skipped.
   */
  @Test
  public void mapsOldAndNewRuleNamesAndHandlesFileLevelFindings() throws Exception {
    assertThat(run("elvis-names.log")).containsExactlyInAnyOrder(
        "E001 src/el.erl:4",
        "E008 src/el.erl:6",
        "E010 src/el.erl",
        "E010 src/el.erl",
        "E009 src/el.erl",
        "E009 src/el.erl:4",
        "E013 src/el.erl:2", "E013 src/el.erl:2", "E013 src/el.erl:2",
        "E005 src/el.erl:1", "E005 src/el.erl:1",
        "E012 src/el.erl:4", "E012 src/el.erl:4");
    // Not imported: the "===>" banner, "abc" (not a line number), state_record_and_type (no rule
    // key) and other/src/missing.erl (not a project file).
  }

  /**
   * Files that share a name (umbrella apps) are told apart by path; a bare name that matches more
   * than one file gives no issue instead of failing the sensor.
   */
  @Test
  public void resolvesFilesSharingANameByPath() throws Exception {
    addFile("apps/b/src/el.erl");

    assertThat(run("elvis-dup.log")).containsExactlyInAnyOrder(
        "E025 src/el.erl:4",
        "E025 apps/b/src/el.erl:2",
        "E025 apps/b/src/el.erl:3");
  }

  @Test
  public void skipsInactiveRules() throws Exception {
    activate("E002");

    assertThat(run("elvis.log")).containsExactly("E002 src/el.erl:6");
  }

  @Test
  public void missingReportCreatesNoIssues() throws Exception {
    assertThat(run("does-not-exist.log")).isEmpty();
  }

  private List<String> run(String reportFile) {
    MapSettings settings = new MapSettings();
    settings.setProperty(ErlangPlugin.ELVIS_FILENAME_KEY, reportFile);
    context.setSettings(settings);

    new ElvisSensor().execute(context);

    List<String> found = new ArrayList<>();
    for (Issue issue : context.allIssues()) {
      IssueLocation location = issue.primaryLocation();
      DefaultInputFile file = (DefaultInputFile) location.inputComponent();
      TextRange range = location.textRange();
      found.add(issue.ruleKey().rule() + " " + file.getProjectRelativePath()
          + (range == null ? "" : ":" + range.start().line()));
    }
    return found;
  }

  private void activateAll() {
    String[] keys = new String[29];
    for (int i = 0; i < keys.length; i++) {
      keys[i] = String.format("E%03d", i + 1);
    }
    activate(keys);
  }

  private void activate(String... keys) {
    ActiveRulesBuilder rules = new ActiveRulesBuilder();
    for (String key : keys) {
      rules.addRule(new NewActiveRule.Builder()
          .setRuleKey(RuleKey.of(ElvisRuleDefinition.REPOSITORY_KEY, key))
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