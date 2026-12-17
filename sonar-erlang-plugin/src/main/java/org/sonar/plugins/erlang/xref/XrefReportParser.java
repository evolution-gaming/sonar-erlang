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

import javax.annotation.CheckForNull;
import javax.annotation.Nullable;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;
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
      "^(?:===> )?(?:(\\S+?\\.[eh]rl):(?:(\\d+):)? )?(Warning: ([^ :]*):([^/]*)/(\\d+) .*)$";
  private static final String REPO_KEY = XrefRuleDefinition.REPOSITORY_KEY;
  private static final Logger LOG = Loggers.get(XrefReportParser.class);
  private final SensorContext context;
  private final Configuration configuration;
  /** Source lines per file, read once for all the rows that point into it. */
  private final Map<InputFile, String[]> fileLines = new HashMap<>();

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
        if (matcher.matches()) {
          saveIssue(ruleManager, matcher, strLine);
        }
      }
    } finally {
      fileLines.clear();
    }
  }

  private void saveIssue(XmlRuleManager ruleManager, Matcher matcher, String strLine) {
    String path = matcher.group(1);
    String lineText = matcher.group(2);
    String message = matcher.group(3);
    String module = matcher.group(4);
    String function = matcher.group(5);

    // Match rule messages against the text from "Warning:" on, so the prefix does not matter.
    String key = ruleManager.getRuleKeyByMessage(message);
    RuleKey ruleKey = RuleKey.of(REPO_KEY, key);
    ActiveRule rule = context.activeRules().find(ruleKey);
    if (rule == null) {
      return;
    }

    InputFile inputFile;
    Integer line = null;
    if (path != null) {
      // rebar3 named the file. When it is not a project file (another app, a dependency under
      // _build/), a file found by module name would most likely be a different file, so skip it.
      inputFile = findByPath(path);
      if (inputFile != null) {
        line = validLine(inputFile, lineText, function);
      }
    } else {
      // Older rebar3 and plain xref name only the module.
      inputFile = findUnique(context.fileSystem().predicates().matchesPathPattern("**/" + module + ".erl"));
    }

    if (inputFile != null) {
      getNewIssue(message, ruleKey, inputFile, line).save();
    } else {
      LOG.debug("Xref: no project file found for line: {}", strLine);
    }
  }

  @CheckForNull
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
  @CheckForNull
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
   * rebar3 reports a function defined in an included .hrl with the .erl path and the .hrl line. So
   * the line is kept only when it is inside the file and starts a clause of the reported function;
   * otherwise the issue is reported on the file only.
   */
  @CheckForNull
  private Integer validLine(InputFile inputFile, @Nullable String lineText, String function) {
    if (lineText == null) {
      return null;
    }
    int line;
    try {
      line = Integer.parseInt(lineText);
    } catch (NumberFormatException e) {
      return null;
    }
    String[] lines = fileLines.computeIfAbsent(inputFile, XrefReportParser::readLines);
    // selectLine() rejects a line past inputFile.lines(), so check that count as well.
    boolean inFile = line >= 1 && line <= inputFile.lines() && line <= lines.length;
    return inFile && startsClause(lines[line - 1], function) ? line : null;
  }

  private static boolean startsClause(String text, String function) {
    String name = function.replace("'", "");
    if (name.isEmpty()) {
      // Otherwise the pattern would accept any line that starts with "(".
      return false;
    }
    return Pattern.compile("\\s*'?" + Pattern.quote(name) + "'?\\s*\\(").matcher(text).lookingAt();
  }

  private static String[] readLines(InputFile inputFile) {
    try {
      return inputFile.contents().split("\\r\\n|\\r|\\n", -1);
    } catch (IOException e) {
      LOG.debug("Xref: could not read {}", inputFile, e);
      return new String[0];
    }
  }

  private NewIssue getNewIssue(String message, RuleKey ruleKey, InputFile inputFile, @Nullable Integer line) {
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
