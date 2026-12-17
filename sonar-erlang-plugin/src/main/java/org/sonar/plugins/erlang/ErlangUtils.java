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
package org.sonar.plugins.erlang;

import org.sonar.api.batch.fs.FilePredicate;
import org.sonar.api.batch.fs.FilePredicates;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.sensor.SensorContext;
import org.sonar.api.batch.sensor.issue.NewIssue;
import org.sonar.api.batch.sensor.issue.NewIssueLocation;
import org.sonar.api.config.Configuration;
import org.sonar.api.rule.RuleKey;

import javax.annotation.CheckForNull;
import javax.annotation.Nullable;
import java.io.File;

public class ErlangUtils {

    public static File findFile(SensorContext context, String fileName) {
        Configuration configuration = context.config();
        String basePath = context.fileSystem().baseDir().getPath();

        // Try to find it in the eunit folder first
        String eunitFolder = configuration.get(ErlangPlugin.EUNIT_FOLDER_KEY).orElse(ErlangPlugin.EUNIT_DEFAULT_FOLDER);
        File eunitReportsDir = new File(basePath, eunitFolder);
        File file = new File(eunitReportsDir, fileName);

        if (file.exists()) {
            return file;
        } else {
            // Try a path from the base directory
            return new File(basePath, fileName);
        }
    }

    /**
     * Find a reported file by its path, then relative to a sub-project of the analysed base
     * directory. Each step must match exactly one file.
     */
    @CheckForNull
    public static InputFile findByPath(SensorContext context, String path) {
        FilePredicates predicates = context.fileSystem().predicates();
        InputFile inputFile = findUnique(context, predicates.hasPath(path));
        if (inputFile == null) {
            inputFile = findUnique(context, predicates.matchesPathPattern("**/" + path));
        }
        return inputFile;
    }

    /**
     * Return the only file matching the predicate, or null when there is none or more than one.
     */
    @CheckForNull
    public static InputFile findUnique(SensorContext context, FilePredicate predicate) {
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
     * Build an issue on the file, on the given line when it is not null.
     */
    public static NewIssue newIssue(SensorContext context, RuleKey ruleKey, InputFile inputFile,
                                    String message, @Nullable Integer line) {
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
