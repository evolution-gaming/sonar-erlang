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
package org.sonar.erlang.parser;

import com.sonar.sslr.api.RecognitionException;
import org.junit.Assume;
import org.junit.Test;
import org.sonar.sslr.parser.LexerlessGrammar;
import org.sonar.sslr.parser.ParserAdapter;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Parses every .erl/.hrl file below a directory and writes a report of the
 * files the grammar rejects. Skipped unless a corpus directory is given:
 * <pre>ERLANG_CORPUS=/path/to/sources mvn -pl erlang-squid test -Dtest=ErlangCorpusTest</pre>
 * The report goes to target/erlang-corpus-report.txt.
 */
public class ErlangCorpusTest {

  private static final long TIMEOUT_SECONDS = 30;

  @Test
  public void parseCorpus() throws Exception {
    String dir = System.getProperty("erlang.corpus", System.getenv("ERLANG_CORPUS"));
    Assume.assumeTrue("no corpus configured", dir != null && !dir.isEmpty());

    List<Path> files;
    try (Stream<Path> walk = Files.walk(Paths.get(dir))) {
      files = walk.filter(Files::isRegularFile)
        .filter(p -> p.toString().endsWith(".erl") || p.toString().endsWith(".hrl"))
        .sorted()
        .collect(Collectors.toList());
    }

    LexerlessGrammar grammar = ErlangGrammarImpl.createGrammar();
    ParserAdapter<LexerlessGrammar> parser = new ParserAdapter<>(StandardCharsets.UTF_8, grammar);
    ExecutorService executor = Executors.newSingleThreadExecutor();
    List<String> failures = new ArrayList<>();
    long start = System.nanoTime();
    try {
      for (Path file : files) {
        String result = parseOne(executor, parser, file.toFile());
        if (result != null) {
          failures.add(file + ":" + result);
          if (result.startsWith("TIMEOUT")) {
            executor.shutdownNow();
            executor = Executors.newSingleThreadExecutor();
            parser = new ParserAdapter<>(StandardCharsets.UTF_8, ErlangGrammarImpl.createGrammar());
          }
        }
      }
    } finally {
      executor.shutdownNow();
    }
    long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

    File report = new File("target/erlang-corpus-report.txt");
    report.getParentFile().mkdirs();
    try (PrintWriter out = new PrintWriter(report, "UTF-8")) {
      out.printf("files=%d failed=%d time=%dms%n", files.size(), failures.size(), millis);
      failures.forEach(out::println);
    }
    System.out.printf("CORPUS files=%d failed=%d time=%dms report=%s%n",
      files.size(), failures.size(), millis, report.getAbsolutePath());
  }

  private static String parseOne(ExecutorService executor, ParserAdapter<LexerlessGrammar> parser, File file)
    throws InterruptedException, IOException {
    Future<?> future = executor.submit(() -> parser.parse(file));
    try {
      future.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
      return null;
    } catch (TimeoutException e) {
      future.cancel(true);
      return "0: TIMEOUT";
    } catch (java.util.concurrent.ExecutionException e) {
      Throwable cause = e.getCause();
      if (cause instanceof RecognitionException) {
        RecognitionException re = (RecognitionException) cause;
        String first = re.getMessage() == null ? "" : re.getMessage().split("\n", 2)[0];
        return re.getLine() + ": " + first;
      }
      return "0: " + cause;
    }
  }
}
