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

import org.sonar.api.batch.fs.FilePredicate;
import org.sonar.api.batch.fs.FilePredicates;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.rule.ActiveRule;
import org.sonar.api.batch.sensor.SensorContext;
import org.sonar.api.batch.sensor.issue.NewIssue;
import org.sonar.api.batch.sensor.issue.NewIssueLocation;
import org.sonar.api.config.Configuration;
import org.sonar.api.rule.RuleKey;
import org.sonar.api.utils.log.Logger;
import org.sonar.api.utils.log.Loggers;
import org.sonar.plugins.erlang.ErlangPlugin;
import org.sonar.plugins.erlang.ErlangUtils;
import org.sonar.plugins.erlang.xml.XmlRuleManager;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read and parse generated xref report
 */
public class XrefReportParser {

  /**
   * One xref warning row. Current rebar3 prints {@code path:line: Warning: ...} (the first row may
   * carry a leading {@code ===> }) and {@code path: Warning: ...} when it has no line. Older rebar3
   * and plain xref print only {@code Warning: ...}.
   * <p>
   * Groups: 1 file path (optional), 2 line (optional), 3 message from "Warning:" on, 4 module.
   */
  private static final String XREF_VIOLATION_ROW_REGEX =
      "^(?:===> )?(?:(\\S+?\\.[eh]rl):(?:([0-9]+):)? )?(Warning: ([^ :]*):([^/]*)/([0-9]+) .*)$";
  private static final String REPO_KEY = XrefRuleDefinition.REPOSITORY_KEY;
  private static final Logger LOG = Loggers.get(XrefReportParser.class);
  private final SensorContext context;
  private final Configuration configuration;

  XrefReportParser(SensorContext context) {
    this.context = context;
    this.configuration = context.config();
  }

  /**
   * Parse xref report results using a set of rules
   *
   * @param ruleManager set of Erlang rules
   */
  public void parse(XmlRuleManager ruleManager) {
    String reportFileName = configuration.get(ErlangPlugin.XREF_FILENAME_KEY).orElse(ErlangPlugin.XREF_DEFAULT_FILENAME);
    File xrefReportFile = ErlangUtils.findFile(context, reportFileName);

    if (xrefReportFile.exists()) {
      try {
        parseXrefReportFile(context, xrefReportFile, ruleManager);
      } catch (FileNotFoundException e) {
        LOG.warn("Xref file not found at: {} have you ran xref before analysis?", reportFileName, e);
      } catch (IOException e) {
        LOG.error("Error while trying to parse xref report at {}.", reportFileName, e);
      }
    } else {
      LOG.warn("Could not find Xref report file at: {} , skipping...", xrefReportFile.getPath());
    }
  }

  /**
   * Get the xref report target directory key.
   *
   * @return repository key
   */
  public static String getRepoKey() {
    return REPO_KEY;
  }

  /**
   * Get current xref report parser configuration
   *
   * @return configuration
   */
  public Configuration getConfiguration() {
    return this.configuration;
  }

  private void parseXrefReportFile(SensorContext context, File xrefReportFile, XmlRuleManager ruleManager) throws IOException {
    DataInputStream in = new DataInputStream(Files.newInputStream(xrefReportFile.toPath()));

    try (BufferedReader breader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {

      String strLine;
      Pattern pattern = Pattern.compile(XREF_VIOLATION_ROW_REGEX);
      while ((strLine = breader.readLine()) != null) {
        Matcher matcher = pattern.matcher(strLine);
        if (!matcher.matches()) {
          continue;
        }

        String path = matcher.group(1);
        String lineText = matcher.group(2);
        String message = matcher.group(3);
        String module = matcher.group(4);

        // Match rule messages against the text from "Warning:" on, so the prefix does not matter.
        String key = ruleManager.getRuleKeyByMessage(message);
        RuleKey ruleKey = RuleKey.of(REPO_KEY, key);
        ActiveRule rule = context.activeRules().find(ruleKey);
        if (rule == null) {
          continue;
        }

        InputFile inputFile = path != null ? findByPath(path) : null;
        Integer line = null;
        if (inputFile != null) {
          // The line belongs to the reported path, so only use it when that path was found.
          line = validLine(inputFile, lineText);
        } else {
          inputFile = findUnique(context.fileSystem().predicates().matchesPathPattern("**/" + module + ".erl"));
        }

        if (inputFile != null) {
          getNewIssue(message, ruleKey, inputFile, line).save();
        } else {
          LOG.debug("Xref: no project file found for line: {}", strLine);
        }
      }
    }
  }

  private InputFile findByPath(String path) {
    FilePredicates predicates = context.fileSystem().predicates();
    InputFile inputFile = findUnique(predicates.hasPath(path));
    if (inputFile == null) {
      // The report may be relative to a sub-project of the analysed base directory.
      inputFile = findUnique(predicates.matchesPathPattern("**/" + path));
    }
    return inputFile;
  }

  /**
   * Return the only file matching the predicate, or null when there is none or more than one.
   */
  private InputFile findUnique(FilePredicate predicate) {
    InputFile found = null;
    for (InputFile inputFile : context.fileSystem().inputFiles(predicate)) {
      if (found != null) {
        return null;
      }
      found = inputFile;
    }
    return found;
  }

  /**
   * rebar3 reports functions defined in a .hrl with the .erl path and the .hrl line, so a line
   * outside the .erl file is dropped and the issue is reported on the file only.
   */
  private static Integer validLine(InputFile inputFile, String lineText) {
    if (lineText == null) {
      return null;
    }
    try {
      int line = Integer.parseInt(lineText);
      return line >= 1 && line <= inputFile.lines() ? line : null;
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private NewIssue getNewIssue(String message, RuleKey ruleKey, InputFile inputFile, Integer line) {
    NewIssue issue = context.newIssue().forRule(ruleKey);
    NewIssueLocation location = issue.newLocation()
        .on(inputFile)
        .message(message);
    if (line != null) {
      location.at(inputFile.selectLine(line));
    }

    issue.at(location);
    return issue;
  }
}
