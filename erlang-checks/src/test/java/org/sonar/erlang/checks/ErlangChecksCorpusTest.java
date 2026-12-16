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

import org.junit.Assume;
import org.junit.Test;
import org.sonar.erlang.ErlangAstScanner;
import org.sonar.squidbridge.AstScanner;
import org.sonar.squidbridge.SquidAstVisitor;
import org.sonar.squidbridge.api.CheckMessage;
import org.sonar.squidbridge.api.SourceCode;
import org.sonar.squidbridge.api.SourceFile;
import org.sonar.squidbridge.indexer.QueryByType;
import org.sonar.sslr.parser.LexerlessGrammar;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Runs the full scanner (all metrics and every check of {@link CheckList}) over every
 * .erl/.hrl file below a directory, and reports the files on which a check or a metric
 * throws. Such an exception aborts a whole SonarQube analysis, so the report must stay empty.
 * Skipped unless a corpus directory is given:
 * <pre>ERLANG_CORPUS=/path/to/sources mvn -pl erlang-checks test -Dtest=ErlangChecksCorpusTest</pre>
 * The report goes to target/erlang-checks-corpus-report.txt.
 */
public class ErlangChecksCorpusTest {

  private static final long TIMEOUT_SECONDS = 60;

  @Test
  public void scanCorpus() throws Exception {
    String dir = System.getProperty("erlang.corpus", System.getenv("ERLANG_CORPUS"));
    Assume.assumeTrue("no corpus configured", dir != null && !dir.isEmpty());

    List<Path> files;
    try (Stream<Path> walk = Files.walk(Paths.get(dir))) {
      files = walk.filter(Files::isRegularFile)
        .filter(p -> p.toString().endsWith(".erl") || p.toString().endsWith(".hrl"))
        .sorted()
        .collect(Collectors.toList());
    }

    // Optional: -Derlang.corpus.details=AtomExhaustionCheck,OsCommandExecutionCheck lists every issue of these checks
    String detailProp = System.getProperty("erlang.corpus.details", "");
    java.util.Set<String> detailChecks = new java.util.HashSet<>(java.util.Arrays.asList(detailProp.split(",")));
    List<String> details = new ArrayList<>();
    List<String> failures = new ArrayList<>();
    Map<String, Integer> issues = new TreeMap<>();
    ExecutorService executor = Executors.newSingleThreadExecutor();
    long start = System.nanoTime();
    try {
      for (Path file : files) {
        Future<List<CheckMessage>> future = executor.submit(() -> scan(file.toFile()));
        try {
          for (CheckMessage message : future.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            String checkName = message.getCheck().getClass().getSimpleName();
            issues.merge(checkName, 1, Integer::sum);
            if (detailChecks.contains(checkName)) {
              details.add(checkName + " " + file + ":" + message.getLine() + " " + message.formatDefaultMessage());
            }
          }
        } catch (TimeoutException e) {
          future.cancel(true);
          failures.add(file + ": TIMEOUT");
          executor.shutdownNow();
          executor = Executors.newSingleThreadExecutor();
        } catch (ExecutionException e) {
          failures.add(file + ": " + describe(e.getCause()));
        }
      }
    } finally {
      executor.shutdownNow();
    }
    long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

    File report = new File("target/erlang-checks-corpus-report.txt");
    report.getParentFile().mkdirs();
    try (PrintWriter out = new PrintWriter(report, "UTF-8")) {
      out.printf("files=%d failed=%d time=%dms%n", files.size(), failures.size(), millis);
      failures.forEach(out::println);
      out.println("issues per check:");
      issues.forEach((check, count) -> out.printf("  %s=%d%n", check, count));
      if (!details.isEmpty()) {
        out.println("details:");
        details.forEach(out::println);
      }
    }
    System.out.printf("CHECKS-CORPUS files=%d failed=%d time=%dms report=%s%n",
      files.size(), failures.size(), millis, report.getAbsolutePath());
  }

  @SuppressWarnings("unchecked")
  private static List<CheckMessage> scan(File file) throws Exception {
    List<SquidAstVisitor<LexerlessGrammar>> checks = new ArrayList<>();
    for (Class<?> checkClass : CheckList.getChecks()) {
      checks.add((SquidAstVisitor<LexerlessGrammar>) checkClass.getDeclaredConstructor().newInstance());
    }
    AstScanner<LexerlessGrammar> scanner = ErlangAstScanner.create(StandardCharsets.UTF_8,
      checks.toArray(new SquidAstVisitor[0]));
    scanner.scanFiles(Collections.singletonList(file));
    List<CheckMessage> messages = new ArrayList<>();
    for (SourceCode source : scanner.getIndex().search(new QueryByType(SourceFile.class))) {
      messages.addAll(source.getCheckMessages());
    }
    return messages;
  }

  /** Root cause plus the first stack frame inside the plugin, to locate the failing check. */
  private static String describe(Throwable t) {
    Throwable root = t;
    while (root.getCause() != null && root.getCause() != root) {
      root = root.getCause();
    }
    String where = "";
    for (StackTraceElement frame : root.getStackTrace()) {
      if (frame.getClassName().startsWith("org.sonar.erlang")) {
        where = " at " + frame;
        break;
      }
    }
    return root + where;
  }
}
